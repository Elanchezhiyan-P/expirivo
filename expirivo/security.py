"""Password hashing (Argon2id), random tokens and login rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque

from argon2 import PasswordHasher as _Argon2
from argon2.exceptions import InvalidHashError, VerificationError

MAX_PASSWORD_LEN = 128
MIN_PASSWORD_LEN = 12

# Above the OWASP baseline (19 MiB, t=2, p=1). Parameters travel inside the encoded
# hash, so they can be raised later and old hashes are upgraded at the next login.
MEMORY_KIB = 47104
TIME_COST = 2
PARALLELISM = 1


class PasswordHasher:
    """Argon2id with a semaphore so concurrent hashing cannot exhaust the memory budget."""

    def __init__(
        self,
        *,
        memory_kib: int = MEMORY_KIB,
        time_cost: int = TIME_COST,
        parallelism: int = PARALLELISM,
        max_concurrent: int = 2,
    ) -> None:
        self._h = _Argon2(time_cost=time_cost, memory_cost=memory_kib, parallelism=parallelism)
        self._sem = threading.BoundedSemaphore(max_concurrent)

    def hash(self, password: str) -> str:
        if len(password) > MAX_PASSWORD_LEN:
            raise ValueError("password too long")
        with self._sem:
            return self._h.hash(password)

    def verify(self, password: str, encoded: str) -> tuple[bool, bool]:
        """Return (ok, needs_rehash). Malformed or empty hashes never verify."""
        if len(password) > MAX_PASSWORD_LEN or not encoded:
            return False, False
        with self._sem:
            try:
                self._h.verify(encoded, password)
            except (VerificationError, InvalidHashError):
                return False, False
        return True, self._h.check_needs_rehash(encoded)

    def dummy_verify(self, password: str) -> None:
        """Burn comparable CPU time for unknown users so timing does not reveal usernames."""
        with self._sem:
            self._h.hash(password[:MAX_PASSWORD_LEN])


def new_token() -> tuple[str, str]:
    """A 32 byte random token (sent to the client) and its SHA-256 hex hash (the only stored form)."""
    token = secrets.token_urlsafe(32)
    return token, hash_token(token)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def equal_hash(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def equal_token(a: str, b: str) -> bool:
    return bool(a) and hmac.compare_digest(a.encode(), b.encode())


class Limiter:
    """Blocks a key after ``max_fails`` failures inside a sliding window (in memory, single process)."""

    def __init__(self, max_fails: int, window_seconds: float, clock=time.monotonic) -> None:  # noqa: ANN001
        self.max, self.window, self.clock = max_fails, window_seconds, clock
        self._fails: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key: str) -> deque[float]:
        q = self._fails[key]
        cut = self.clock() - self.window
        while q and q[0] < cut:
            q.popleft()
        if not q:
            self._fails.pop(key, None)
            return deque()
        return q

    def blocked(self, key: str) -> tuple[bool, float]:
        with self._lock:
            q = self._prune(key)
            if len(q) < self.max:
                return False, 0.0
            return True, q[0] + self.window - self.clock()

    def fail(self, key: str) -> None:
        with self._lock:
            self._prune(key)
            if len(self._fails) > 10000:
                self._fails.clear()  # bound memory against key flooding
            self._fails[key].append(self.clock())

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)
