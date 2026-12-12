"""AES-256-GCM encryption for secrets saved through the UI. The master key never touches the database."""

from __future__ import annotations

import base64
import binascii
import os
from collections.abc import Callable
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PREFIX = "v1:"


class SecretError(ValueError):
    """Bad key or undecryptable value."""


def generate_key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


def decode_key(text: str) -> bytes:
    """Parse a 32 byte key encoded as base64 (standard or URL, padded or not)."""
    text = text.strip()
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(text + "=" * (-len(text) % 4))
        except (binascii.Error, ValueError):
            continue
        if len(raw) == 32:
            return raw
    raise SecretError("master key must be 32 random bytes encoded as base64 (run: expirivo genkey)")


def load_key(value: str, file: str) -> bytes:
    if value:
        return decode_key(value)
    if file:
        try:
            return decode_key(Path(file).read_text(encoding="utf-8"))
        except OSError as e:
            raise SecretError(f"read master key file: {e}") from e
    raise SecretError(
        "no master key: set EXPIRIVO_MASTER_KEY or EXPIRIVO_MASTER_KEY_FILE (generate one with: expirivo genkey)"
    )


DEFAULT_KEY_FILE = "master.key"


def key_path(file: str) -> Path:
    """Where the key file lives: the configured path, else ``master.key`` in the working directory."""
    return Path(file or DEFAULT_KEY_FILE)


def find_key(value: str, file: str) -> bytes | None:
    """The configured key, or None when none exists yet (first run, before setup creates one).

    A set EXPIRIVO_MASTER_KEY wins. Otherwise the key file is used if it exists. A file that is
    present but unreadable or malformed is an error, never silently replaced.
    """
    if value:
        return decode_key(value)
    path = key_path(file)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as e:
        raise SecretError(f"read master key file: {e}") from e
    return decode_key(text)


def write_key_file(path: Path, key_text: str) -> None:
    """Create the key file exclusively (never overwrites) and readable by the owner only."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(key_text + "\n")


class Box:
    """Encrypts and decrypts saved secrets. May start without a key on a first run (see ``install``)."""

    def __init__(self, key: bytes | None = None, *, reload: Callable[[], bytes | None] | None = None) -> None:
        self._aead: AESGCM | None = None
        self._reload = reload
        if key is not None:
            self.install(key)

    def install(self, key: bytes) -> None:
        if len(key) != 32:
            raise SecretError(f"master key must be 32 bytes, got {len(key)}")
        self._aead = AESGCM(key)

    @property
    def ready(self) -> bool:
        """True once a key is loaded. Another worker may have created the key file, so look again."""
        if self._aead is None and self._reload is not None:
            key = self._reload()
            if key is not None:
                self.install(key)
        return self._aead is not None

    def _need(self) -> AESGCM:
        if not self.ready or self._aead is None:
            raise SecretError("no master key yet: finish the first-run setup or set EXPIRIVO_MASTER_KEY")
        return self._aead

    def seal(self, plaintext: str) -> str:
        """Encrypt with a fresh random nonce: ``v1:`` + base64(nonce || ciphertext)."""
        aead = self._need()
        nonce = os.urandom(12)
        return PREFIX + base64.b64encode(nonce + aead.encrypt(nonce, plaintext.encode(), None)).decode()

    def open(self, sealed: str) -> str:
        aead = self._need()
        if not sealed.startswith(PREFIX):
            raise SecretError("unrecognised secret format")
        try:
            raw = base64.b64decode(sealed.removeprefix(PREFIX), validate=True)
        except (binascii.Error, ValueError) as e:
            raise SecretError("corrupt secret") from e
        if len(raw) < 12 + 16:
            raise SecretError("corrupt secret")
        try:
            return aead.decrypt(raw[:12], raw[12:], None).decode()
        except InvalidTag as e:
            raise SecretError("cannot decrypt secret: wrong master key or corrupt data") from e
