"""Guest demo access and the account email check."""

from datetime import date

import pytest

from expirivo import repo
from expirivo.repo import ItemData
from expirivo.web.views import email_error

from .webutil import Browser


@pytest.fixture
def b(factory):
    browser = Browser(factory)
    browser.setup_and_login()
    browser.post("/logout")
    return browser


def enter(b):
    b.cfg.demo = True
    return b.post("/demo", {})


def test_demo_is_off_by_default(b):
    assert "View the demo" not in b.get("/login").text
    assert b.post("/demo", {}).status_code == 404


def test_guest_sees_sample_items_but_cannot_change_anything(b, factory):
    b.cfg.demo = True
    assert "View the demo" in b.get("/login").text
    assert enter(b).status_code == 303
    assert "example.com domain" in b.get("/items").text
    assert b.get("/account").status_code == 403
    assert b.get("/settings").status_code == 403
    assert b.post("/account/password", {"password": "x", "confirm": "x"}).status_code == 403
    assert b.post("/items/filters", {"name": "n"}).status_code == 403
    assert b.post("/logout").status_code == 303


def test_demo_refuses_when_there_are_real_items(b, factory):
    with factory() as db:
        repo.create_item(db, ItemData(name="real", type="api_key", expiry_date=date(2030, 1, 1)))
        db.commit()
    assert enter(b).status_code == 403


def test_guest_loses_access_when_real_items_appear(b, factory):
    assert enter(b).status_code == 303
    with factory() as db:
        repo.create_item(db, ItemData(name="real", type="api_key", expiry_date=date(2030, 1, 1)))
        db.commit()
    assert b.get("/items").status_code == 303


@pytest.mark.parametrize("email", ["a@mailinator.com", "a@eu.yopmail.com", "A@Guerrillamail.COM"])
def test_disposable_email_is_refused(email):
    assert "Temporary email" in email_error(email)


@pytest.mark.parametrize("email", ["a@b", "no-at-sign", "two@@example.com", "space @example.com"])
def test_malformed_email_is_refused(email):
    assert "valid email" in email_error(email)


def test_normal_email_is_accepted():
    assert email_error("first.last+tag@yahoo.co.in") == ""
    assert email_error("security@company.com") == ""
