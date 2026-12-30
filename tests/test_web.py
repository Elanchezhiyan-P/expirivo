"""Browser-level tests of the server-rendered UI."""

from __future__ import annotations

from datetime import date, timedelta

import pytest

from expirivo import repo
from expirivo.security import PasswordHasher
from tests.webutil import PASSWORD, Browser

ITEM = {
    "name": "api.example.com",
    "type": "certificate",
    "expiry_date": "2031-01-15",
    "owner": "platform",
    "tags": "Prod, web",
    "thresholds": "30, 7",
    "renewal_link": "",
    "notes": "",
}


@pytest.fixture
def b(factory):
    return Browser(factory)


@pytest.fixture
def admin(b):
    b.setup_and_login()
    return b


def add_user(factory, username: str, role: str) -> None:
    with factory() as db:
        h = PasswordHasher(memory_kib=64, time_cost=1, parallelism=1).hash(PASSWORD)
        repo.create_user(db, username, "", h, role)
        db.commit()


def test_setup_gate_and_single_admin(b):
    r = b.get("/")
    assert r.status_code == 303 and r.headers["location"] == "/setup"
    assert "Create account" in b.get("/setup").text
    bad = b.post("/setup", {"username": "a", "password": "short", "confirm": "x"})
    assert bad.status_code == 422 and "at least 12" in bad.text
    b.setup_and_login()
    again = b.post("/setup", {"username": "evil", "password": PASSWORD, "confirm": PASSWORD})
    assert again.status_code == 403


def test_setup_creates_master_key_when_missing(factory, tmp_path):
    from expirivo import secretbox
    from expirivo.config import Config

    key_file = tmp_path / "keys" / "master.key"
    cfg = Config(database_url="x", master_key_file=str(key_file))
    br = Browser(factory, cfg=cfg)
    br.box = secretbox.Box(None, reload=lambda: secretbox.find_key("", str(key_file)))
    br.app.state.box = br.box
    assert not br.box.ready
    br.get("/setup")
    r = br.post(
        "/setup",
        {
            "first_name": "Ada",
            "username": "admin",
            "email": "admin@gmail.com",
            "password": PASSWORD,
            "confirm": PASSWORD,
        },
    )
    assert r.status_code == 200 and "Save your master key" in r.text
    saved = key_file.read_text(encoding="utf-8").strip()
    assert saved in r.text
    assert br.box.ready and br.box.open(br.box.seal("x")) == "x"
    assert secretbox.decode_key(saved) == secretbox.find_key("", str(key_file))
    assert br.post("/login", {"username": "admin", "password": PASSWORD}).status_code == 303


def test_setup_reports_unwritable_key_location(factory, tmp_path):
    from expirivo import secretbox
    from expirivo.config import Config

    blocker = tmp_path / "file"
    blocker.write_text("x")
    cfg = Config(database_url="x", master_key_file=str(blocker / "master.key"))
    br = Browser(factory, cfg=cfg)
    br.app.state.box = secretbox.Box(None)
    br.get("/setup")
    r = br.post(
        "/setup",
        {
            "first_name": "Ada",
            "username": "admin",
            "email": "admin@gmail.com",
            "password": PASSWORD,
            "confirm": PASSWORD,
        },
    )
    assert r.status_code == 500 and "Cannot create the master key file" in r.text
    assert br.get("/setup").status_code == 200  # no admin was created


def test_login_logout_and_rate_limit(b):
    b.setup_and_login()
    assert b.get("/").status_code == 200
    assert b.post("/logout").status_code == 303
    assert b.get("/").headers["location"] == "/login"
    for _ in range(5):
        assert b.post("/login", {"username": "admin", "password": "wrong wrong wrong"}).status_code == 401
    r = b.post("/login", {"username": "admin", "password": PASSWORD})
    assert r.status_code == 429 and "Retry-After" in r.headers


def test_csrf_is_enforced(admin):
    admin.get("/items")
    assert admin.c.post("/items", data=ITEM).status_code == 403
    assert admin.c.post("/items", data={**ITEM, "csrf_token": "x" * 43}).status_code == 403
    headers = {"Sec-Fetch-Site": "cross-site"}
    assert admin.c.post("/items", data={**ITEM, "csrf_token": admin.csrf}, headers=headers).status_code == 403
    headers = {"Origin": "https://evil.example"}
    assert admin.c.post("/items", data={**ITEM, "csrf_token": admin.csrf}, headers=headers).status_code == 403


def test_item_lifecycle(admin):
    r = admin.post("/items", ITEM)
    assert r.status_code == 303 and r.headers["location"].startswith("/items/1")
    detail = admin.get("/items/1")
    assert detail.status_code == 200
    assert "api.example.com" in detail.text and "prod" in detail.text and "30,7" in detail.text
    assert "api.example.com" in admin.get("/items?q=EXAMPLE").text
    assert "No items match" in admin.get("/items?q=zzz").text
    assert admin.post("/items/1", {**ITEM, "name": "renamed.example.com"}).status_code == 303
    assert "renamed.example.com" in admin.get("/").text
    r = admin.post("/items/1/delete")
    assert r.status_code == 303 and r.headers["location"].startswith("/items")
    assert admin.get("/items/1").status_code == 404


def test_item_validation(admin):
    r = admin.post("/items", {**ITEM, "name": "", "expiry_date": "soon", "thresholds": "0,x"})
    assert r.status_code == 422
    assert "Enter a name." in r.text and "YYYY-MM-DD" in r.text and "invalid threshold" in r.text
    assert admin.post("/items", {**ITEM, "renewal_link": "javascript:alert(1)"}).status_code == 422


def test_htmx_returns_fragments(admin):
    modal = admin.htmx("GET", "/items/new", csrf=False)
    assert modal.status_code == 200 and "<html" not in modal.text and "modal-title" in modal.text
    r = admin.htmx("POST", "/items", ITEM)
    assert r.status_code == 204 and r.headers["HX-Redirect"].startswith("/items/1")
    table = admin.htmx("GET", "/items", csrf=False)
    assert "<html" not in table.text and "api.example.com" in table.text


def test_non_admin_and_read_only_items(b, factory):
    b.setup_and_login()
    add_user(factory, "bob", "user")
    bob = b.new_browser()
    assert bob.post("/login", {"username": "bob", "password": PASSWORD}).status_code == 303
    bob.post("/items", ITEM)
    assert bob.post("/items/1/delete").status_code == 403
    assert bob.get("/items/1/delete").status_code == 403
    assert bob.get("/settings").status_code == 403
    with factory() as db:
        repo.create_item(db, repo.ItemData("synced", "domain", date(2031, 1, 1)), "rdap")
        db.commit()
    assert bob.get("/items/2/edit").status_code == 403
    assert "read-only" in bob.get("/items/2").text


def test_dashboard_status_and_navigation(admin, factory):
    soon = date(2026, 6, 15) + timedelta(days=3)  # the test clock is fixed at 2026-06-15
    admin.post("/items", {**ITEM, "name": "soon", "expiry_date": soon.isoformat()})
    page = admin.get("/").text
    assert "1 item needs you soon" in page and "1 due within 7 days" in page and "Due within 7 days" in page
    assert "Renew" in page and "Good " in page and "Up next" in page
    assert 'href="/settings"' in page  # admins see the settings link


def test_headers_health_static_and_404(b):
    r = b.get("/healthz")
    assert r.status_code == 200 and r.json() == {"status": "ok"}
    r = b.get("/static/app.css")
    assert r.status_code == 200
    b.setup_and_login()
    r = b.get("/")
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY" and "strict-transport-security" in r.headers
    nf = b.get("/nope")
    assert nf.status_code == 404 and "Page not found" in nf.text


def test_login_page_offers_sso_only_when_configured(b):
    b.setup_and_login()
    b.post("/logout")
    assert "Sign in with" not in b.get("/login").text


def test_passenger_entry_point_is_importable_and_wsgi():
    import importlib.util
    from pathlib import Path

    src = Path(__file__).resolve().parent.parent / "passenger_wsgi.py"
    assert "from expirivo.wsgi import application" in src.read_text(encoding="utf-8")
    assert importlib.util.find_spec("a2wsgi") is not None


SMTP_FORM = {
    "kind": "smtp",
    "name": "mail",
    "enabled": "on",
    "host": "smtp.example.com",
    "port": "587",
    "security": "starttls",
    "username": "",
    "from_addr": "Expirivo <alerts@example.com>",
    "to": "ops@example.com",
    "cc": "lead@example.com",
    "bcc": "audit@example.com",
    "password": "",
}


def test_smtp_channel_saves_cc_and_bcc(admin, factory):
    assert admin.post("/settings/channels", SMTP_FORM).status_code == 303
    with factory() as db:
        ch = repo.list_channels(db)[0]
        assert ch.config["cc"] == "lead@example.com" and ch.config["bcc"] == "audit@example.com"
        cid = ch.id
    edit = admin.get(f"/settings/channels/{cid}/edit").text
    assert "lead@example.com" in edit and "audit@example.com" in edit


def test_smtp_channel_rejects_bad_cc_and_bcc(admin):
    r = admin.post("/settings/channels", {**SMTP_FORM, "cc": "nope", "bcc": "also nope"})
    assert r.status_code == 422 and r.text.count("invalid address") == 2
    ok = admin.post("/settings/channels", {**SMTP_FORM, "cc": "", "bcc": ""})
    assert ok.status_code == 303  # both are optional
