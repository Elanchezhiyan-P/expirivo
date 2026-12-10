from datetime import date, timedelta

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext

from expirivo import constants as c
from expirivo import repo
from expirivo.engine import Status
from expirivo.models import Base, now_utc
from expirivo.repo import ConflictError, ItemData, ListFilter


def d(s: str) -> date:
    return date.fromisoformat(s)


def test_migrations_match_models(engine):
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == [], f"models and migrations drifted: {diff}"


def test_first_admin_only_once(db):
    repo.create_first_admin(db, "admin", "", "h")
    with pytest.raises(ConflictError):
        repo.create_first_admin(db, "other", "", "h")
    with pytest.raises(ConflictError):
        repo.create_user(db, "ADMIN", "", "h", c.ROLE_USER)  # usernames are case-insensitive
    assert repo.get_user_by_username(db, "AdMiN").role == c.ROLE_ADMIN


def test_sessions_expiry_and_disable(db):
    u = repo.create_first_admin(db, "admin", "", "h")
    repo.create_session(db, "hash", u.id, 3600)
    assert repo.get_session_user(db, "hash").id == u.id
    assert repo.get_session_user(db, "nope") is None
    repo.create_session(db, "old", u.id, -10)
    assert repo.get_session_user(db, "old") is None
    repo.purge_expired_sessions(db)
    repo.set_user_disabled(db, u, True)
    assert repo.get_session_user(db, "hash") is None


def seed(db):
    for name, typ, owner, exp, tags in [
        ("api.example.com cert", "certificate", "alice", "2026-06-10", ["Prod", "web"]),
        ("example.com domain", "domain", "bob", "2026-06-20", ["prod"]),
        ("CI deploy key", "api_key", "alice", "2026-07-10", []),
        ("Support contract", "contract", "carol", "2026-12-01", ["vendor"]),
        ("100%_literal", "other", "", "2026-06-15", []),
    ]:
        repo.create_item(db, ItemData(name=name, type=typ, owner=owner, expiry_date=d(exp), tags=tags))


def test_item_crud_and_tags(db):
    item = repo.create_item(
        db, ItemData(name="x", type="api_key", expiry_date=d("2026-07-01"), tags=[" B ", "a", "b"], thresholds=[3, 10])
    )
    assert item.tags == ["a", "b"]
    assert item.threshold_list == [10, 3]
    repo.update_item(db, item, ItemData(name="renamed", type="api_key", expiry_date=d("2026-07-01"), tags=["z"]))
    db.expire_all()
    again = repo.get_item(db, item.id)
    assert (again.name, again.tags) == ("renamed", ["z"])
    repo.delete_item(db, again)
    assert repo.get_item(db, item.id) is None


def test_list_filter_sort_paginate(db):
    seed(db)
    today = d("2026-06-15")

    def lst(**kw):
        return repo.list_items(db, ListFilter(today=today, **kw))

    items, total = lst()
    assert total == 5 and items[0].name == "api.example.com cert"
    assert lst(sort="-expiry")[0][0].name == "Support contract"
    assert lst(q="EXAMPLE")[1] == 2
    items, total = lst(q="100%_")
    assert total == 1 and items[0].name == "100%_literal"  # LIKE wildcards are escaped
    assert lst(type="domain")[1] == 1
    assert lst(owner="alice")[1] == 2
    assert lst(tag="PROD")[1] == 2
    for status, want in {Status.EXPIRED: 1, Status.DUE7: 2, Status.DUE30: 1, Status.HEALTHY: 1}.items():
        assert lst(status=status)[1] == want, status
    page2, total = lst(page_size=2, page=2)
    assert (total, len(page2)) == (5, 2)
    assert repo.status_counts(db, today)[Status.DUE7] == 2
    owners, tags = repo.facets(db)
    assert owners == ["alice", "bob", "carol"] and tags == ["prod", "vendor", "web"]


def test_sync_source_add_update_remove_keep(db):
    def disc(ext, name, exp):
        return ItemData(name=name, type="certificate", expiry_date=d(exp), external_id=ext, tags=["T"])

    res = repo.sync_source(
        db, "inventory", [disc("a", "A", "2027-01-01"), disc("b", "B", "2027-02-01"), disc("c", "C", "2027-03-01")]
    )
    assert res.added == 3
    id_a = repo.get_item_by_external(db, "inventory", "a").id
    res = repo.sync_source(
        db, "inventory", [disc("a", "A renamed", "2028-01-01"), disc("d", "D", "2027-04-01")], keep=["c"]
    )
    assert (res.added, res.updated, res.removed) == (1, 1, 1)
    a = repo.get_item(db, id_a)
    assert (a.name, a.expiry_date.year, a.source, a.tags) == ("A renamed", 2028, "inventory", ["t"])
    assert len(repo.all_items(db)) == 3  # a, c (kept), d


def test_sync_is_isolated_per_source(db):
    repo.create_item(db, ItemData(name="ui", type="other", expiry_date=d("2027-01-01")))
    one = ItemData(name="X", type="other", expiry_date=d("2027-01-01"), external_id="x")
    repo.sync_source(db, "inventory", [one])
    repo.sync_source(db, "tls-probe", [one])
    repo.sync_source(db, "inventory", [])
    assert len(repo.all_items(db)) == 2


def test_alert_records_fire_once_retry_and_reset(db):
    item = repo.create_item(db, ItemData(name="x", type="api_key", expiry_date=d("2026-07-01")))
    ch = repo.create_channel(db, "hook", "webhook", {}, "", True)
    with pytest.raises(ConflictError):
        repo.create_channel(db, "hook", "webhook", {}, "", True)
    exp = item.expiry_date
    repo.record_alert(db, item.id, 7, exp, ch.id, c.ALERT_FAILED, "boom")
    assert repo.alert_state(db, item.id, 7, exp, ch.id) == "failed"
    repo.record_alert(db, item.id, 7, exp, ch.id, c.ALERT_SENT)
    assert repo.alert_state(db, item.id, 7, exp, ch.id) == "sent"
    repo.record_alert(db, item.id, 7, exp, ch.id, c.ALERT_FAILED, "late failure")
    assert repo.alert_state(db, item.id, 7, exp, ch.id) == "sent"  # never downgraded
    assert repo.alert_state(db, item.id, 7, d("2027-07-01"), ch.id) == ""  # new expiry date resets
    hist = repo.list_alerts(db, item.id)
    assert len(hist) == 1 and hist[0].attempts == 2


def test_targets_and_settings(db):
    t = repo.create_target(db, "tls", "example.com:443", "bob", ["B", "a"])
    with pytest.raises(ConflictError):
        repo.create_target(db, "tls", "example.com:443", "", [])
    repo.record_target_result(db, t.id, "boom")
    db.expire_all()
    got = repo.list_targets(db, "tls")[0]
    assert got.last_error == "boom" and got.last_checked and got.tag_list == ["a", "b"]
    assert repo.list_targets(db, "rdap") == []
    assert repo.get_setting(db, "k", "def") == "def"
    repo.set_setting(db, "k", "1")
    repo.set_setting(db, "k", "2")
    assert repo.get_setting(db, "k") == "2"


def test_identity_helpers_and_tokens(db):
    a = repo.create_user(db, "alice", "Alice@Example.com", "h", c.ROLE_USER)
    assert repo.get_user_by_unique_email(db, "alice@example.com").id == a.id
    repo.create_user(db, "alice2", "alice@example.com", "h", c.ROLE_USER)
    assert repo.get_user_by_unique_email(db, "alice@example.com") is None  # ambiguous
    repo.link_identity(db, "https://idp", "sub1", a.id)
    repo.link_identity(db, "https://idp", "sub1", a.id)  # idempotent
    assert repo.get_user_by_identity(db, "https://idp", "sub1").id == a.id
    new = repo.create_oidc_user(db, "alice", "n@example.com", "https://idp", "sub2")
    assert new.username == "alice-2" or new.username.startswith("alice-")
    tok = repo.create_api_token(db, "ci", "h" * 64, c.SCOPE_READ, a.id)
    assert repo.get_api_token_by_hash(db, "h" * 64).id == tok.id
    repo.touch_api_token(db, tok)
    assert tok.last_used_at is not None
    repo.delete_api_token(db, tok.id)
    assert repo.get_api_token_by_hash(db, "h" * 64) is None


def test_upsert_external(db):
    data = ItemData(name="n", type="api_key", expiry_date=d("2027-01-01"), external_id="k1")
    item, created = repo.upsert_external(db, "api", data)
    assert created
    data.expiry_date = now_utc().date() + timedelta(days=400)
    again, created = repo.upsert_external(db, "api", data)
    assert not created and again.id == item.id
