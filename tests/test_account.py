"""Self-service account page: profile email and password change."""

from __future__ import annotations

import pytest

from expirivo import repo
from tests.test_web import add_user
from tests.webutil import PASSWORD, Browser

NEW = "A brand new passphrase 2!"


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
    r = b.post("/account/profile", {"email": "  Admin@Gmail.com "})
    assert r.status_code == 303 and r.headers["location"] == "/account?ok=profile"
    with factory() as db:
        assert repo.get_user_by_username(db, "admin").email == "Admin@Gmail.com"
    assert "Profile saved." in b.get("/account?ok=profile").text
    assert b.post("/account/profile", {"email": ""}).status_code == 422  # email is required


def test_email_validation_and_uniqueness(b, factory):
    bad = b.post("/account/profile", {"email": "not-an-email"})
    assert bad.status_code == 422 and "valid email" in bad.text
    with factory() as db:
        repo.create_user(db, "bob", "bob@gmail.com", "", "user")
        db.commit()
    dup = b.post("/account/profile", {"email": "BOB@gmail.com"})
    assert dup.status_code == 422 and "already uses" in dup.text


def test_email_is_locked_when_sso_is_enabled(b):
    b.app.state.oidc = object()
    assert b.post("/account/profile", {"email": "x@gmail.com"}).status_code == 403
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
        repo.create_user(db, "sso", "sso@gmail.com", "", "user")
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


@pytest.mark.parametrize(
    ("password", "missing"),
    [
        ("ALL CAPITALS 1!", "a small letter"),
        ("no capitals 1!", "a capital letter"),
        ("No numbers here!", "a number"),
        ("No symbol here 1", "a symbol"),
    ],
)
def test_new_password_needs_each_character_kind(b, password, missing):
    r = b.post("/account/password", {"current_password": PASSWORD, "password": password, "confirm": password})
    assert r.status_code == 422 and f"Add {missing}." in r.text


def test_sign_in_with_email_or_username(b):
    for name in ("admin", "ADMIN@Gmail.com"):
        r = b.new_browser().post("/login", {"username": name, "password": PASSWORD})
        assert r.status_code == 303, name
    assert b.new_browser().post("/login", {"username": "nobody@gmail.com", "password": PASSWORD}).status_code == 401


@pytest.mark.parametrize(("email", "message"), [("", "valid email"), ("Admin@gmail.com", "already uses")])
def test_new_user_needs_a_unique_email(b, email, message):
    form = {
        "first_name": "Carol",
        "username": "carol",
        "email": email,
        "role": "user",
        "password": PASSWORD,
        "confirm": PASSWORD,
    }
    r = b.post("/settings/users", form)
    assert r.status_code == 422 and message in r.text


def _fresh(factory):
    br = Browser(factory)
    br.get("/setup")
    return br


def _setup(br, email):
    form = {"first_name": "Ada", "email": email, "password": PASSWORD, "confirm": PASSWORD}
    return br.post("/setup", form)


def test_setup_needs_only_an_email(factory):
    br = _fresh(factory)
    assert _setup(br, "first.last@gmail.com").status_code == 303
    assert br.post("/login", {"username": "first.last@gmail.com", "password": PASSWORD}).status_code == 303
    with factory() as db:
        assert repo.get_user_by_username(db, "first.last")


def test_company_addresses_are_accepted_and_disposable_ones_refused(factory):
    br = _fresh(factory)
    for email in ("a@mailinator.com", "a@eu.yopmail.com"):
        r = _setup(br, email)
        assert r.status_code == 422 and "Temporary email" in r.text
    assert _setup(br, "Boss@Acme.co.in").status_code == 303
    br.post("/login", {"username": "boss@acme.co.in", "password": PASSWORD})
    user = {"first_name": "Bo", "role": "user", "password": PASSWORD, "confirm": PASSWORD}
    assert br.post("/settings/users", {**user, "email": "friend@mailinator.com"}).status_code == 422
    assert br.post("/settings/users", {**user, "email": "devops@company.com"}).status_code == 303
    assert br.post("/account/profile", {"email": "boss@trashmail.com"}).status_code == 422
