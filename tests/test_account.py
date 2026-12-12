"""Self-service account page: profile email and password change."""

from __future__ import annotations

import pytest

from expirivo import repo
from tests.test_web import add_user
from tests.webutil import PASSWORD, Browser

NEW = "a brand new passphrase"


@pytest.fixture
def b(factory):
    br = Browser(factory)
    br.setup_and_login()
    return br


def test_requires_sign_in(factory):
    anon = Browser(factory)
    anon.setup_and_login()
    anon.post("/logout")
    assert anon.get("/account").headers["location"] == "/login"
    assert anon.post(
        "/account/password", {"current_password": PASSWORD, "password": NEW, "confirm": NEW}
    ).status_code in (
        303,
        401,
        403,
    )


def test_page_renders_for_every_role(b, factory):
    page = b.get("/account")
    assert page.status_code == 200 and "Change password" in page.text and "admin" in page.text
    add_user(factory, "bob", "user")
    other = b.new_browser()
    assert other.post("/login", {"username": "bob", "password": PASSWORD}).status_code == 303
    assert other.get("/account").status_code == 200


def test_update_email(b, factory):
    r = b.post("/account/profile", {"email": "  Admin@Example.com "})
    assert r.status_code == 303 and r.headers["location"] == "/account?ok=profile"
    with factory() as db:
        assert repo.get_user_by_username(db, "admin").email == "Admin@Example.com"
    assert "Profile saved." in b.get("/account?ok=profile").text
    assert b.post("/account/profile", {"email": ""}).status_code == 303  # clearing is allowed


def test_email_validation_and_uniqueness(b, factory):
    bad = b.post("/account/profile", {"email": "not-an-email"})
    assert bad.status_code == 422 and "valid email" in bad.text
    with factory() as db:
        repo.create_user(db, "bob", "bob@example.com", "", "user")
        db.commit()
    dup = b.post("/account/profile", {"email": "BOB@example.com"})
    assert dup.status_code == 422 and "already uses" in dup.text


def test_email_is_locked_when_sso_is_enabled(b):
    b.app.state.oidc = object()
    assert b.post("/account/profile", {"email": "x@example.com"}).status_code == 403
    assert "readonly" in b.get("/account").text


def test_change_password(b):
    old = b.new_browser()
    assert old.post("/login", {"username": "admin", "password": PASSWORD}).status_code == 303
    assert old.get("/").status_code == 200

    r = b.post("/account/password", {"current_password": PASSWORD, "password": NEW, "confirm": NEW})
    assert r.status_code == 303 and r.headers["location"] == "/account?ok=pwchanged"
    assert b.get("/").status_code == 200  # this session survives
    assert old.get("/").status_code == 303  # other sessions are signed out

    fresh = b.new_browser()
    assert fresh.post("/login", {"username": "admin", "password": PASSWORD}).status_code == 401
    assert fresh.post("/login", {"username": "admin", "password": NEW}).status_code == 303


@pytest.mark.parametrize(
    ("current", "new", "confirm", "message"),
    [
        (PASSWORD, "short", "short", "at least 12"),
        (PASSWORD, NEW, "different passphrase", "do not match"),
        (PASSWORD, PASSWORD, PASSWORD, "different from the current"),
        ("wrong current password", NEW, NEW, "current password is not correct"),
    ],
)
def test_password_change_rejections(b, current, new, confirm, message):
    r = b.post("/account/password", {"current_password": current, "password": new, "confirm": confirm})
    assert r.status_code == 422 and message in r.text
    # the old password still works
    assert b.new_browser().post("/login", {"username": "admin", "password": PASSWORD}).status_code == 303


def test_current_password_guessing_is_rate_limited(b):
    for _ in range(5):
        assert (
            b.post(
                "/account/password", {"current_password": "nope nope nope", "password": NEW, "confirm": NEW}
            ).status_code
            == 422
        )
    r = b.post("/account/password", {"current_password": PASSWORD, "password": NEW, "confirm": NEW})
    assert r.status_code == 429 and "Retry-After" in r.headers


def test_sso_only_account_has_no_password_form(b, factory):
    with factory() as db:
        repo.create_user(db, "sso", "sso@example.com", "", "user")
        db.commit()
    from expirivo.security import new_token

    token, hashed = new_token()
    with factory() as db:
        user = repo.get_user_by_username(db, "sso")
        repo.create_session(db, hashed, user.id, 3600)
        db.commit()
    other = b.new_browser()
    other.get("/login")
    other.c.cookies.set("__Host-expirivo_session", token)
    page = other.get("/account")
    assert page.status_code == 200 and "single sign-on" in page.text and "Change password" not in page.text
    assert (
        other.post("/account/password", {"current_password": "x", "password": NEW, "confirm": NEW}).status_code == 403
    )
