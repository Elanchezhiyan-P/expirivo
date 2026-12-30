import base64
import hashlib
import time
from urllib.parse import parse_qs, urlsplit

import pytest
from joserfc import jwt
from joserfc.jwk import KeySet, RSAKey

from expirivo import constants as c
from expirivo import repo
from expirivo.config import Config
from expirivo.oidc import OidcConfig

from .helpers import LocalServer
from .webutil import PASSWORD, SESSION_COOKIE, Browser


class MockIdp:
    """A minimal OpenID Provider: discovery, JWKS and a token endpoint that checks PKCE."""

    def __init__(self):
        self.key = RSAKey.generate_key(2048, parameters={"kid": "k1", "use": "sig"})
        self.codes: dict[str, dict] = {}
        self.server = LocalServer()
        self.server.handler = self._handle

    @property
    def url(self) -> str:
        return self.server.url

    def _handle(self, req):
        path = req["path"].split("?")[0]
        if path == "/.well-known/openid-configuration":
            return (
                200,
                {
                    "issuer": self.url,
                    "authorization_endpoint": self.url + "/authorize",
                    "token_endpoint": self.url + "/token",
                    "jwks_uri": self.url + "/jwks",
                    "id_token_signing_alg_values_supported": ["RS256"],
                },
                {},
            )
        if path == "/jwks":
            return 200, KeySet([self.key]).as_dict(private=False), {}
        if path == "/token":
            form = {k: v[0] for k, v in parse_qs(req["body"]).items()}
            grant = self.codes.pop(form.get("code", ""), None)
            challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
                .rstrip(b"=")
                .decode()
            )
            if not grant or grant["challenge"] != challenge:
                return 400, {"error": "invalid_grant"}, {}
            token = jwt.encode({"alg": "RS256", "kid": "k1"}, grant["claims"], self.key)
            return 200, {"access_token": "at", "token_type": "Bearer", "id_token": token}, {}
        return 404, "", {}

    def issue(self, auth_url: str, **override) -> str:
        q = {k: v[0] for k, v in parse_qs(urlsplit(auth_url).query).items()}
        now = int(time.time())
        claims = {
            "iss": self.url,
            "aud": "client-1",
            "sub": "sub-123",
            "nonce": q["nonce"],
            "iat": now,
            "exp": now + 3600,
            "email": "alice@gmail.com",
            "email_verified": True,
            "preferred_username": "alice",
        }
        claims.update(override)
        code = "code-" + q["state"][:8]
        self.codes[code] = {"challenge": q["code_challenge"], "claims": claims}
        return code

    def close(self):
        self.server.close()


@pytest.fixture
def idp():
    p = MockIdp()
    yield p
    p.close()


def oidc_browser(factory, idp, auto_create=False) -> Browser:
    cfg = Config(
        database_url="x",
        oidc_issuer=idp.url,
        oidc_client_id="client-1",
        oidc_client_secret="s3cret",
        oidc_name="TestID",
        oidc_auto_create=auto_create,
        base_url="http://127.0.0.1",
    )
    return Browser(factory, cfg=cfg)


def first_user(b: Browser) -> None:
    b.get("/setup")
    b.post(
        "/setup",
        {
            "first_name": "Ada",
            "username": "admin",
            "email": "Alice@Gmail.com",
            "password": PASSWORD,
            "confirm": PASSWORD,
        },
    )


def begin(b: Browser) -> tuple[str, str]:
    r = b.get("/auth/oidc/login")
    assert r.status_code == 302, r.text
    url = r.headers["location"]
    q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    assert q["code_challenge_method"] == "S256" and q["nonce"] and q["state"] and q["scope"]
    assert b.c.cookies.get("__Host-expirivo_oidc") == q["state"]  # state is bound to this browser
    return url, q["state"]


def test_links_by_verified_email_then_by_identity(factory, idp):
    b = oidc_browser(factory, idp)
    first_user(b)
    assert "Sign in with TestID" in b.get("/login").text
    url, state = begin(b)
    r = b.get(f"/auth/oidc/callback?code={idp.issue(url)}&state={state}")
    assert r.status_code == 303 and b.signed_in
    assert "<strong>Ada</strong>" in b.get("/").text
    # a returning identity uses the stored link even if the email changed
    b2 = b.new_browser()
    url, state = begin(b2)
    code = idp.issue(url, email="other@gmail.com", email_verified=False)
    assert b2.get(f"/auth/oidc/callback?code={code}&state={state}").status_code == 303 and b2.signed_in


def test_refuses_unverified_email_and_unknown_users(factory, idp):
    b = oidc_browser(factory, idp)
    first_user(b)
    url, state = begin(b)
    r = b.get(f"/auth/oidc/callback?code={idp.issue(url, email_verified=False)}&state={state}")
    assert r.status_code == 403 and not b.signed_in and "No Expirivo account is linked" in r.text
    url, state = begin(b)
    r = b.get(f"/auth/oidc/callback?code={idp.issue(url, email='stranger@gmail.com', sub='sub-9')}&state={state}")
    assert r.status_code == 403 and not b.signed_in


def test_auto_create_and_passwordless(factory, idp):
    b = oidc_browser(factory, idp, auto_create=True)
    first_user(b)
    url, state = begin(b)
    code = idp.issue(url, email="new.person@gmail.com", sub="sub-new", preferred_username="admin")
    assert b.get(f"/auth/oidc/callback?code={code}&state={state}").status_code == 303 and b.signed_in
    with factory() as db:
        u = repo.get_user_by_identity(db, idp.url, "sub-new")
        assert (u.role, u.username, u.password_hash) == (c.ROLE_USER, "admin-2", "")
    other = b.new_browser()
    other.get("/login")
    assert other.post("/login", {"username": "admin-2", "password": ""}).status_code == 401


@pytest.mark.parametrize(
    ("name", "override"),
    [
        ("wrong nonce", {"nonce": "attacker"}),
        ("expired token", {"exp": 1}),
        ("wrong audience", {"aud": "someone-else"}),
        ("wrong issuer", {"iss": "https://evil.example"}),
    ],
)
def test_rejects_bad_tokens(factory, idp, name, override):
    b = oidc_browser(factory, idp, auto_create=True)
    first_user(b)
    url, state = begin(b)
    r = b.get(f"/auth/oidc/callback?code={idp.issue(url, **override)}&state={state}")
    assert r.status_code == 401 and not b.signed_in, name


def test_state_must_belong_to_this_browser_and_is_single_use(factory, idp):
    b = oidc_browser(factory, idp, auto_create=True)
    first_user(b)
    url, state = begin(b)
    code = idp.issue(url)
    attacker = b.new_browser()
    assert attacker.get(f"/auth/oidc/callback?code={code}&state={state}").status_code == 400
    assert b.get(f"/auth/oidc/callback?code={code}&state={state}").status_code == 303
    b.c.cookies.set("__Host-expirivo_oidc", state)  # replay with the cookie restored
    assert b.get(f"/auth/oidc/callback?code={idp.issue(url)}&state={state}").status_code == 401


def test_provider_error_disabled_user_and_unconfigured(factory, idp):
    b = oidc_browser(factory, idp)
    first_user(b)
    _, state = begin(b)
    assert b.get(f"/auth/oidc/callback?error=access_denied&state={state}").status_code == 401
    with factory() as db:
        carol = repo.create_user(db, "carol", "carol@gmail.com", "", c.ROLE_USER)
        repo.set_user_disabled(db, carol, True)
        db.commit()
    url, state = begin(b)
    code = idp.issue(url, email="carol@gmail.com", sub="carol-sub")
    assert b.get(f"/auth/oidc/callback?code={code}&state={state}").status_code == 403 and not b.signed_in
    plain = Browser(factory)
    first_user(plain)
    assert plain.get("/auth/oidc/login").status_code == 404
    assert "Sign in with" not in plain.get("/login").text


def test_config_validation():
    good = OidcConfig("https://login.example.com", "a", "b", "https://x.example/auth/oidc/callback")
    good.validate()
    for bad in (
        OidcConfig("http://login.example.com", "a", "b", good.redirect_url),
        OidcConfig(good.issuer, "a", "", good.redirect_url),
        OidcConfig(good.issuer, "a", "b", "/auth/oidc/callback"),
        OidcConfig("login", "a", "b", good.redirect_url),
    ):
        with pytest.raises(ValueError):
            bad.validate()
    OidcConfig("http://localhost:9000", "a", "b", good.redirect_url).validate()  # loopback http is allowed


def test_session_cookie_is_not_set_on_failure(factory, idp):
    b = oidc_browser(factory, idp)
    first_user(b)
    url, state = begin(b)
    b.get(f"/auth/oidc/callback?code={idp.issue(url, exp=1)}&state={state}")
    assert b.c.cookies.get(SESSION_COOKIE) is None
