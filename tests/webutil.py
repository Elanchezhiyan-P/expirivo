"""A TestClient wrapper that mirrors how a browser talks to the app."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient

from expirivo.config import Config
from expirivo.secretbox import Box
from expirivo.security import PasswordHasher
from expirivo.web.app import create_app

PASSWORD = "Correct horse battery 1!"
CSRF_COOKIE = "__Host-expirivo_csrf"
SESSION_COOKIE = "__Host-expirivo_session"


class Fixed:
    """A movable clock."""

    def __init__(self) -> None:
        self.now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


class Browser:
    def __init__(
        self,
        factory,
        *,
        allow_private: bool = False,
        scheduler=None,
        cfg: Config | None = None,
        clock=None,
    ) -> None:
        self.factory = factory
        self.cfg = cfg or Config(database_url="x", allow_private_targets=allow_private, base_url="")
        self.box = Box(bytes(32))
        self.app = create_app(
            self.cfg,
            factory,
            self.box,
            scheduler=scheduler,
            clock=clock or Fixed(),
            hasher=PasswordHasher(memory_kib=64, time_cost=1, parallelism=1),
        )
        # https so the Secure cookies are sent, as they would be behind a TLS proxy
        self.c = TestClient(self.app, base_url="https://testserver", follow_redirects=False)

    def new_browser(self) -> Browser:
        other = Browser.__new__(Browser)
        other.factory, other.cfg, other.box, other.app = self.factory, self.cfg, self.box, self.app
        other.c = TestClient(self.app, base_url="https://testserver", follow_redirects=False)
        return other

    @property
    def csrf(self) -> str:
        return self.c.cookies.get(CSRF_COOKIE, "")

    def get(self, path: str, **kw):  # noqa: ANN003, ANN201
        return self.c.get(path, **kw)

    def htmx(self, method: str, path: str, data: dict | None = None, csrf: bool = True):  # noqa: ANN201
        h = {"HX-Request": "true"}
        if csrf:
            h["X-CSRF-Token"] = self.csrf
        return self.c.request(method, path, data=data, headers=h)

    def post(self, path: str, data: dict | None = None):  # noqa: ANN201
        if not self.csrf:
            self.get("/login")
        return self.c.post(path, data={**(data or {}), "csrf_token": self.csrf})

    def setup_and_login(self, username: str = "admin", email: str = "") -> None:
        email = email or f"{username}@gmail.com"
        self.get("/setup")
        r = self.post(
            "/setup",
            {"first_name": "Test", "username": username, "email": email, "password": PASSWORD, "confirm": PASSWORD},
        )
        assert r.status_code == 303, r.text
        r = self.post("/login", {"username": username, "password": PASSWORD})
        assert r.status_code == 303, r.text

    @property
    def signed_in(self) -> bool:
        return bool(self.c.cookies.get(SESSION_COOKIE))
