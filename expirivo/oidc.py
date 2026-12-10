"""OpenID Connect login: authorization code flow with PKCE, state and nonce.

ID tokens are verified with joserfc (signature against the provider's JWKS, issuer,
audience, expiry and nonce).
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit

import httpx
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet

STATE_TTL = 600.0
MAX_PENDING = 1000
ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"]


class OidcError(Exception):
    """A login failure; the message is for logs, not for users."""


@dataclass
class Claims:
    issuer: str
    subject: str
    email: str = ""
    email_verified: bool = False
    username: str = ""


@dataclass
class OidcConfig:
    issuer: str
    client_id: str
    client_secret: str
    redirect_url: str
    name: str = "single sign-on"

    def validate(self) -> None:
        u = urlsplit(self.issuer)
        loop = u.hostname in ("localhost", "127.0.0.1", "::1")
        if not u.netloc or (u.scheme != "https" and not (u.scheme == "http" and loop)):
            raise ValueError("oidc issuer must be a full https URL")
        if not self.client_id or not self.client_secret:
            raise ValueError("oidc client id and client secret are required")
        r = urlsplit(self.redirect_url)
        if not r.netloc or not r.path.endswith("/auth/oidc/callback"):
            raise ValueError("oidc needs EXPIRIVO_BASE_URL so the redirect URL can be built")


class Provider:
    """Discovery is lazy so an unreachable identity provider never blocks startup."""

    def __init__(self, cfg: OidcConfig, clock=time.monotonic) -> None:  # noqa: ANN001
        self.cfg, self.clock = cfg, clock
        self.name = cfg.name or "single sign-on"
        self._lock = threading.Lock()
        self._meta: dict | None = None
        self._jwks: KeySet | None = None
        self._pending: dict[str, tuple[str, str, float]] = {}

    # -- discovery -------------------------------------------------------

    def _discover(self) -> dict:
        with self._lock:
            if self._meta is None:
                url = self.cfg.issuer.rstrip("/") + "/.well-known/openid-configuration"
                try:
                    meta = httpx.get(url, timeout=15, trust_env=False).raise_for_status().json()
                except (httpx.HTTPError, ValueError) as e:
                    raise OidcError(f"oidc discovery: {type(e).__name__}") from e
                if meta.get("issuer") != self.cfg.issuer:
                    raise OidcError("oidc discovery: issuer mismatch")
                self._meta = meta
            return self._meta

    def _keys(self, refresh: bool = False) -> KeySet:
        meta = self._discover()
        with self._lock:
            if self._jwks is None or refresh:
                try:
                    doc = httpx.get(meta["jwks_uri"], timeout=15, trust_env=False).raise_for_status().json()
                    self._jwks = KeySet.import_key_set(doc)
                except (httpx.HTTPError, ValueError, KeyError) as e:
                    raise OidcError(f"oidc jwks: {type(e).__name__}") from e
            return self._jwks

    # -- flow ------------------------------------------------------------

    def start(self) -> tuple[str, str]:
        """Begin a login: returns (provider URL, state). The caller binds ``state`` to the browser."""
        meta = self._discover()
        state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        with self._lock:
            now = self.clock()
            self._pending = {k: v for k, v in self._pending.items() if now - v[2] < STATE_TTL}
            if len(self._pending) >= MAX_PENDING:
                raise OidcError("too many pending logins")
            self._pending[state] = (nonce, verifier, now)
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.cfg.client_id,
                "redirect_uri": self.cfg.redirect_url,
                "scope": "openid email profile",
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        return f"{meta['authorization_endpoint']}?{query}", state

    def finish(self, state: str, code: str) -> Claims:
        """Complete a login: consume the state, exchange the code and verify the ID token."""
        with self._lock:
            pending = self._pending.pop(state, None)  # single use
        if pending is None or self.clock() - pending[2] > STATE_TTL:
            raise OidcError("login session expired or unknown")
        nonce, verifier, _ = pending
        meta = self._discover()
        try:
            resp = httpx.post(
                meta["token_endpoint"],
                timeout=20,
                trust_env=False,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self.cfg.redirect_url,
                    "client_id": self.cfg.client_id,
                    "client_secret": self.cfg.client_secret,
                    "code_verifier": verifier,
                },
            )
        except httpx.HTTPError as e:
            raise OidcError(f"code exchange failed: {type(e).__name__}") from e
        if resp.status_code != 200:
            raise OidcError(f"code exchange failed: HTTP {resp.status_code}")
        raw = resp.json().get("id_token")
        if not raw:
            raise OidcError("provider returned no id_token")
        claims = self._verify(raw, nonce)
        sub = str(claims.get("sub") or "")
        if not sub:
            raise OidcError("id token has no subject")
        return Claims(
            issuer=self.cfg.issuer,
            subject=sub,
            email=str(claims.get("email") or "").strip(),
            email_verified=claims.get("email_verified") is True,
            username=str(claims.get("preferred_username") or claims.get("name") or ""),
        )

    def _verify(self, raw: str, nonce: str) -> dict:
        registry = jwt.JWTClaimsRegistry(
            iss={"essential": True, "value": self.cfg.issuer},
            aud={"essential": True, "value": self.cfg.client_id},
            exp={"essential": True},
            nonce={"essential": True, "value": nonce},
        )
        for refresh in (False, True):  # refetch the key set once for rotated keys
            try:
                token = jwt.decode(raw, self._keys(refresh), algorithms=ALGORITHMS)
                registry.validate(token.claims)
                return token.claims
            except JoseError as e:
                if refresh:
                    raise OidcError(f"id token rejected: {type(e).__name__}") from e
        raise OidcError("id token rejected")  # pragma: no cover
