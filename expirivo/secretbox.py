"""AES-256-GCM encryption for secrets saved through the UI. The master key never touches the database."""

from __future__ import annotations

import base64
import binascii
import os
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


class Box:
    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise SecretError(f"master key must be 32 bytes, got {len(key)}")
        self._aead = AESGCM(key)

    def seal(self, plaintext: str) -> str:
        """Encrypt with a fresh random nonce: ``v1:`` + base64(nonce || ciphertext)."""
        nonce = os.urandom(12)
        return PREFIX + base64.b64encode(nonce + self._aead.encrypt(nonce, plaintext.encode(), None)).decode()

    def open(self, sealed: str) -> str:
        if not sealed.startswith(PREFIX):
            raise SecretError("unrecognised secret format")
        try:
            raw = base64.b64decode(sealed.removeprefix(PREFIX), validate=True)
        except (binascii.Error, ValueError) as e:
            raise SecretError("corrupt secret") from e
        if len(raw) < 12 + 16:
            raise SecretError("corrupt secret")
        try:
            return self._aead.decrypt(raw[:12], raw[12:], None).decode()
        except InvalidTag as e:
            raise SecretError("cannot decrypt secret: wrong master key or corrupt data") from e
