"""One organisation must never see or change another's data."""

from __future__ import annotations

import uuid
from datetime import date

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from expirivo import cli, notify, repo, secretbox, tenancy
from expirivo import constants as c
from expirivo.db import make_engine, make_session_factory, migrate
from expirivo.models import Item, User
from expirivo.repo import ItemData
from expirivo.scheduler import Scheduler
from expirivo.security import PasswordHasher, hash_token
from tests.conftest import FIXED_NOW, TEST_URL, USING_POSTGRES
from tests.webutil import PASSWORD, Browser

SECRET_NAME = "alpha-only-thing"


def _item(name: str = SECRET_NAME, **kw) -> ItemData:
    return ItemData(
        name=name, type="api_key", expiry_date=date(2026, 6, 18), owner="alpha-owner", tags=["alpha-tag"], **kw
    )


@pytest.fixture
def two(factory):
    """Organisation 1 holds data; "bob" administers organisation 2, which is empty."""
    a = Browser(factory)
    a.setup_and_login()
    with factory() as db:
        item = repo.create_item(db, _item(external_id="shared-id"), c.SOURCE_API)
        ui_item = repo.create_item(db, _item(f"{SECRET_NAME}-ui"))
        ch = repo.create_channel(db, "alpha-hook", "webhook", {}, a.box.seal("https://a.example.com/x"), True)
        target = repo.create_target(db, c.TARGET_TLS, "alpha.example.com:443", "", [])
        repo.add_audit(db, "admin", "item.create", SECRET_NAME)
        repo.create_api_token(db, "alpha-token", hash_token("exp_alpha"), c.SCOPE_WRITE, 1)
        repo.set_setting(db, c.SETTING_FEED_TOKEN, a.box.seal("alpha-feed"))
        org = repo.create_organisation(db, "Beta")
        db.commit()
        ids = {"item": item.id, "ui": ui_item.id, "channel": ch.id, "target": target.id, "org": org.id}
    with factory() as db:
        tenancy.set_scope(db, ids["org"])
        bob = repo.create_user(
            db,
            "bob",
            "bob@beta.example",
            PasswordHasher(memory_kib=64, time_cost=1, parallelism=1).hash(PASSWORD),
            c.ROLE_ADMIN,
        )
        repo.create_api_token(db, "beta-token", hash_token("exp_beta"), c.SCOPE_WRITE, bob.id)
        repo.set_setting(db, c.SETTING_FEED_TOKEN, a.box.seal("beta-feed"))
        db.commit()
        ids["bob"] = bob.id
    b = a.new_browser()
    assert b.post("/login", {"username": "bob", "password": PASSWORD}).status_code == 303
    return a, b, ids


PAGES = (
    "/",
    "/items",
    "/items?view=board",
    "/items?mine=1",
    "/items/export.csv",
    f"/search.json?q={SECRET_NAME[:5]}",
    "/schedule?m=2026-06",
    "/items/new",
    "/sources",
    "/settings",
    "/settings/alerts",
    "/settings/audit",
    "/settings/health",
    "/settings/tokens",
    "/settings/probes",
    "/settings/users",
    "/account",
)


@pytest.mark.parametrize("path", PAGES)
def test_pages_show_nothing_of_another_organisation(two, path):
    _a, b, _ = two
    r = b.get(path)
    assert r.status_code == 200
    body = r.text.replace(f"q={SECRET_NAME[:5]}", "")
    for leak in (
        SECRET_NAME,
        "alpha-owner",
        "alpha-tag",
        "alpha-hook",
        "alpha.example.com:443",
        "alpha-token",
        "admin@gmail.com",
    ):
        assert leak not in body, (path, leak)


def test_rows_of_another_organisation_cannot_be_opened_or_changed(two, factory):
    _a, b, ids = two
    for item in (ids["item"], ids["ui"]):
        for path in (f"/items/{item}", f"/items/{item}/edit", f"/items/{item}/renew", f"/items/{item}/delete"):
            assert b.get(path).status_code == 404, path
        for action in ("archive", "restore", "delete", "snooze", "unsnooze"):
            assert b.post(f"/items/{item}/{action}").status_code == 404, action
        assert (
            b.post(f"/items/{item}", {"name": "taken", "type": "api_key", "expiry_date": "2030-01-01"}).status_code
            == 404
        )
    b.post("/items/bulk", {"ids": [ids["ui"]], "action": "owner", "owner": "mallory"})
    assert b.get(f"/settings/channels/{ids['channel']}/edit").status_code == 404
    assert b.post(f"/settings/channels/{ids['channel']}/test").status_code == 404
    b.post(f"/settings/channels/{ids['channel']}/delete")
    b.post(f"/settings/probes/{ids['target']}/delete")
    b.post("/settings/tokens/1/delete")
    for action, data in (("role", {"role": "viewer"}), ("status", {"disabled": "1"}), ("2fa/reset", {})):
        assert b.post(f"/settings/users/1/{action}", data).status_code == 404, action
    password = {"password": "Another long pass 2!", "confirm": "Another long pass 2!"}
    assert b.post("/settings/users/1/password", password).status_code == 404
    b.post("/settings/calendar/delete")
    with factory() as db:
        item = repo.get_item(db, ids["ui"])
        assert item.name == f"{SECRET_NAME}-ui" and item.owner == "alpha-owner" and not item.archived
        assert repo.get_channel(db, ids["channel"]) and repo.get_target(db, ids["target"])
        assert repo.get_setting(db, c.SETTING_FEED_TOKEN)
        assert len(repo.list_api_tokens(db)) == 1
        assert repo.get_member(db, 1).role == c.ROLE_ADMIN


def test_names_and_targets_can_repeat_across_organisations(two, factory):
    _a, _b, ids = two
    with factory() as db:
        tenancy.set_scope(db, ids["org"])
        repo.create_channel(db, "alpha-hook", "webhook", {}, "", True)
        repo.create_target(db, c.TARGET_TLS, "alpha.example.com:443", "", [])
        repo.create_item(db, _item(external_id="shared-id"), c.SOURCE_API)
        db.commit()


def test_api_tokens_are_bound_to_their_organisation(two, factory):
    a, _b, ids = two
    beta = {"Authorization": "Bearer exp_beta"}
    assert a.c.get("/api/v1/items", headers=beta).json()["total"] == 0
    assert a.c.get("/api/v1/summary", headers=beta).json()["total"] == 0
    assert a.c.get(f"/api/v1/items/{ids['item']}", headers=beta).status_code == 404
    assert a.c.delete("/api/v1/items/shared-id", headers=beta).status_code == 404
    body = {"name": "beta thing", "type": "api_key", "expires_on": "2027-01-01"}
    assert a.c.put("/api/v1/items/shared-id", json=body, headers=beta).status_code == 201
    with factory() as db:
        assert repo.get_item(db, ids["item"]).name == SECRET_NAME
    assert a.c.get("/api/v1/items", headers={"Authorization": "Bearer exp_alpha"}).json()["total"] == 2


def test_calendar_feed_holds_only_its_own_items(two):
    a, _b, _ = two
    assert SECRET_NAME in a.c.get("/calendar/alpha-feed.ics").text
    beta = a.c.get("/calendar/beta-feed.ics")
    assert beta.status_code == 200 and SECRET_NAME not in beta.text


def test_scheduler_sends_each_organisation_to_its_own_channels(two, factory, monkeypatch):
    a, _b, ids = two
    with factory() as db:
        tenancy.set_scope(db, ids["org"])
        repo.create_channel(db, "beta-hook", "webhook", {}, a.box.seal("https://b.example.com/x"), True)
        repo.create_item(db, _item("beta-thing"))
        db.commit()
    sent: list[tuple[str, str]] = []

    class Fake:
        def __init__(self, name):
            self.name = name

        def send(self, msg):
            sent.append((self.name, msg.item_name))

    monkeypatch.setattr(notify, "build", lambda ch, _box, **_kw: Fake(ch.name))
    scheduler = Scheduler(factory, a.box, clock=lambda: FIXED_NOW)
    summary = scheduler.run_once()
    assert sorted(sent) == [
        ("alpha-hook", SECRET_NAME),
        ("alpha-hook", f"{SECRET_NAME}-ui"),
        ("beta-hook", "beta-thing"),
    ]
    assert summary.items == 3 and scheduler.org_summaries[ids["org"]].items == 1


def test_switching_organisation_needs_membership(two, factory):
    a, b, ids = two
    assert b.post("/org/switch", {"org_id": 1}).status_code == 404
    assert a.post("/org/switch", {"org_id": ids["org"]}).status_code == 404
    with factory() as db:
        repo.add_member(db, ids["org"], repo.get_user_by_username(db, "admin"), c.ROLE_VIEWER)
        db.commit()
    assert "Beta" in a.get("/").text
    assert a.post("/org/switch", {"org_id": ids["org"]}).status_code == 303
    assert SECRET_NAME not in a.get("/items").text
    assert a.get("/items/new").status_code == 403  # only a viewer there
    assert a.post("/org/switch", {"org_id": 1}).status_code == 303
    assert SECRET_NAME in a.get("/items").text


def test_shared_account_cannot_be_taken_over_by_one_organisation(two, factory):
    a, _b, ids = two
    with factory() as db:
        repo.add_member(db, 1, repo.get_user(db, ids["bob"]), c.ROLE_USER)
        db.commit()
    new = {"password": "Another long pass 2!", "confirm": "Another long pass 2!"}
    assert a.post(f"/settings/users/{ids['bob']}/password", new).status_code == 403
    assert a.post(f"/settings/users/{ids['bob']}/status", {"disabled": "1"}).status_code == 403
    assert a.post(f"/settings/users/{ids['bob']}/2fa/reset").status_code == 403
    assert a.post(f"/settings/users/{ids['bob']}/role", {"role": "viewer"}).status_code == 303
    with factory() as db:
        tenancy.set_scope(db, ids["org"])
        assert repo.get_member(db, ids["bob"]).role == c.ROLE_ADMIN  # their role elsewhere is untouched


def test_unscoped_session_sees_and_writes_nothing(two, factory):
    with factory() as db:
        tenancy.set_scope(db, None)
        assert repo.all_items(db) == []
        assert db.scalars(select(Item.name)).all() == []
        assert repo.facets(db) == ([], [])
        with pytest.raises(tenancy.TenantError):
            repo.create_item(db, _item("orphan"))


def test_a_scoped_session_cannot_write_into_another_organisation(two, factory):
    with factory() as db:
        db.add(Item(org_id=two[2]["org"], name="x", type="other", expiry_date=date(2030, 1, 1)))
        with pytest.raises(tenancy.TenantError):
            db.flush()


def test_create_org_command(db_url, factory, monkeypatch, tmp_path, capsys):
    url, schema = db_url
    if schema:
        url = f"{url}{'&' if '?' in url else '?'}options=-csearch_path%3D{schema}"
    monkeypatch.setenv("EXPIRIVO_DATABASE_URL", url)
    monkeypatch.setenv("EXPIRIVO_MASTER_KEY", secretbox.generate_key())
    monkeypatch.delenv("EXPIRIVO_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)
    with factory() as db:
        repo.create_first_admin(db, "admin", "", "hash")
        db.commit()
    assert cli.main(["create-org", "Acme", "--admin", "nobody"]) == 2
    assert cli.main(["create-org", "Acme", "--admin", "admin"]) == 0
    with factory() as db:
        assert [n for _, n in repo.user_organisations(db, db.scalar(select(User.id)))] == ["My organisation", "Acme"]


@pytest.mark.skipif(not USING_POSTGRES, reason="row level security is a PostgreSQL feature")
def test_row_level_security_holds_without_the_application_filter(two, engine):
    """Raw SQL as an ordinary role: the database itself keeps organisations apart."""
    org = two[2]["org"]
    with engine.connect() as conn:
        tx = conn.begin()
        schema = conn.scalar(text("SELECT current_schema()"))
        # A superuser is not bound by the policies, so act as an ordinary role for this transaction.
        if conn.scalar(text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")):
            role = f"rls_{schema}"
            conn.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
            conn.execute(text(f'GRANT USAGE ON SCHEMA "{schema}" TO "{role}"'))
            conn.execute(text(f'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA "{schema}" TO "{role}"'))
            conn.execute(text(f'GRANT USAGE ON ALL SEQUENCES IN SCHEMA "{schema}" TO "{role}"'))
            conn.execute(text(f'SET LOCAL ROLE "{role}"'))

        def scope(value: str) -> None:
            conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": value})

        def names() -> set[str]:
            return set(conn.scalars(text("SELECT name FROM items")))

        assert names() == set()  # nothing said about who is asking
        scope(str(org))
        assert names() == set()
        assert conn.execute(text("UPDATE items SET owner = 'mallory'")).rowcount == 0
        assert conn.execute(text("DELETE FROM channels")).rowcount == 0
        scope("1")
        assert SECRET_NAME in names()
        scope("*")
        assert SECRET_NAME in names()
        scope(str(org))
        with pytest.raises(DBAPIError):
            conn.execute(
                text(
                    "INSERT INTO targets (org_id, kind, value, owner, tags, last_error, created_at) "
                    "VALUES (1, 'tls', 'evil:443', '', '', '', now())"
                )
            )
        tx.rollback()


@pytest.mark.parametrize("revision", ["0006"])
def test_upgrade_moves_existing_data_into_one_organisation(tmp_path, revision):
    """An installation from before organisations keeps everything, in one organisation."""
    url = f"sqlite:///{tmp_path / 'old.db'}"
    schema = None
    if USING_POSTGRES:
        url, schema = TEST_URL, "t_" + uuid.uuid4().hex[:12]
        admin = make_engine(url)
        with admin.begin() as conn:
            conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = make_engine(url, schema=schema)
    try:
        migrate(engine, revision)
        with engine.begin() as conn:
            now = {"now": FIXED_NOW}
            conn.execute(
                text(
                    "INSERT INTO users (username, email, password_hash, role, disabled, created_at, totp_secret_enc, "
                    "totp_enabled, totp_last_step, first_name, last_name, currency) VALUES "
                    "('old', '', 'hash', 'admin', false, :now, '', false, 0, '', '', '')"
                ),
                now,
            )
            conn.execute(
                text(
                    "INSERT INTO items (name, type, owner, expiry_date, source, external_id, notes, renewal_link, "
                    "thresholds, created_at, updated_at, owner_email, cost_minor, currency, attrs) VALUES "
                    "('kept', 'other', '', '2030-01-01', 'ui', '', '', '', '', :now, :now, '', 0, '', '{}')"
                ),
                now,
            )
            conn.execute(
                text(
                    "INSERT INTO channels (name, kind, config, secret_enc, enabled, created_at) "
                    "VALUES ('hook', 'webhook', '{}', '', true, :now)"
                ),
                now,
            )
            conn.execute(
                text("INSERT INTO settings (key, value) VALUES ('default_thresholds', '9'), ('recovery:1', 'h')")
            )
        with engine.begin() as conn:
            # Rows that hang off a table the upgrade changes must survive it.
            now = {"now": FIXED_NOW}
            conn.execute(text("INSERT INTO item_tags (item_id, tag) VALUES (1, 'kept-tag')"))
            conn.execute(
                text(
                    "INSERT INTO renewals (item_id, old_expiry, new_expiry, renewed_at, renewed_by) "
                    "VALUES (1, '2029-01-01', '2030-01-01', :now, 'old')"
                ),
                now,
            )
            conn.execute(
                text(
                    "INSERT INTO alerts (item_id, threshold, expiry_date, channel_id, status, error, attempts, "
                    "sent_at, recipient) VALUES (1, 30, '2030-01-01', 1, 'sent', '', 1, :now, '')"
                ),
                now,
            )
            conn.execute(
                text(
                    "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, user_agent, ip) "
                    "VALUES ('s', 1, :now, :now, '', '')"
                ),
                now,
            )
        migrate(engine)
        factory = make_session_factory(engine, org_id=1)
        with factory() as db:
            assert [i.name for i in repo.all_items(db)] == ["kept"]
            assert [ch.name for ch in repo.list_channels(db)] == ["hook"]
            assert repo.get_user_by_username(db, "old").role == c.ROLE_ADMIN
            assert repo.get_setting(db, "default_thresholds") == "9"
            assert repo.get_global_setting(db, "recovery:1") == "h"
            assert repo.get_item(db, 1).tags == ["kept-tag"]
            assert len(repo.list_renewals(db, 1)) == 1 and len(repo.list_alerts(db, 1)) == 1
            assert db.scalar(text("SELECT count(*) FROM sessions")) == 1
    finally:
        engine.dispose()
        if schema:
            with admin.begin() as conn:
                conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
            admin.dispose()
