"""Renew, snooze, routing, digest, CSV, calendar, audit, health, saved filters, sessions and two-factor."""

from __future__ import annotations

import base64
import re
import time
from datetime import date, timedelta

import pytest

from expirivo import repo, totp
from expirivo.ical import build_ics
from expirivo.models import now_utc
from expirivo.repo import ItemData
from expirivo.scheduler import SETTING_DIGEST_DAY, SETTING_DIGEST_ENABLED, build_digest
from expirivo.security import hash_token
from expirivo.web.views import add_scheme
from tests.test_scheduler import Fixture
from tests.test_web import ITEM, add_user
from tests.webutil import PASSWORD, Browser

NEW = "a brand new passphrase"


@pytest.fixture
def b(factory):
    br = Browser(factory)
    br.setup_and_login()
    return br


def make_item(b, **over) -> int:
    r = b.post("/items", {**ITEM, **over})
    assert r.status_code == 303, r.text
    return int(r.headers["location"].split("?")[0].rsplit("/", 1)[1])


# ------------------------------------------------------------------ units


def test_add_scheme():
    assert add_scheme("example.com/renew") == "https://example.com/renew"
    assert add_scheme("example.com:8443/x") == "https://example.com:8443/x"
    for kept in ("https://a.io", "http://a.io", "javascript:alert(1)", "data:text/html,x", "mailto:a@b.c", ""):
        assert add_scheme(kept) == kept


def test_totp_matches_rfc_6238_vector():
    secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
    assert totp.verify(secret, "287082", now=59) == 1
    assert totp.verify(secret, "287082", last_step=1, now=59) is None  # a code works once
    assert totp.verify(secret, "000000", now=59) is None
    assert totp.verify(secret, "12345", now=59) is None
    assert totp.provisioning_uri(secret, "ann@x").startswith("otpauth://totp/Expirivo%3Aann%40x?secret=")


def test_ical_escaping_and_folding(db):
    item = repo.create_item(
        db, ItemData(name="a, b; c\nnew " + "x" * 120, type="domain", expiry_date=date(2027, 3, 1), owner="Ops")
    )
    ics = build_ics([item], "https://x.example", now_utc())
    assert ics.startswith("BEGIN:VCALENDAR\r\n") and ics.endswith("END:VCALENDAR\r\n")
    assert "DTSTART;VALUE=DATE:20270301" in ics and "DTEND;VALUE=DATE:20270302" in ics
    assert "a\\, b\; c\\nnew" in ics
    assert all(len(line.encode()) <= 75 for line in ics.split("\r\n"))
    assert "URL:https://x.example/items/" in ics


# -------------------------------------------------------------- scheduler


def test_snooze_pauses_alerts_until_it_ends(factory):
    f = Fixture(factory, "2026-06-20")  # 5 days left
    try:
        with factory() as db:
            repo.snooze_item(db, repo.get_item(db, f.item_id), date(2026, 6, 17))
            db.commit()
        assert f.run().sent == 0 and f.hits == 0
        f.clock.now += timedelta(days=3)  # 18 June: snooze over
        assert f.run().sent == 1 and f.hits == 1
    finally:
        f.hook.close()


def test_channel_owner_routing(factory):
    f = Fixture(factory, "2026-06-20")
    try:
        with factory() as db:
            ch = repo.list_channels(db)[0]
            repo.update_channel(db, ch, ch.name, {"owners": "Payments, Identity"}, ch.secret_enc, True)
            db.commit()
        assert f.run().sent == 0  # the item has no owner, so this channel skips it
        with factory() as db:
            repo.get_item(db, f.item_id).owner = " payments "
            db.commit()
        assert f.run().sent == 1
    finally:
        f.hook.close()


def test_weekly_digest_sends_once_on_the_chosen_day(factory):
    f = Fixture(factory, "2026-07-30")  # 45 days away: no alert, and outside the digest window
    try:
        with factory() as db:
            repo.set_setting(db, SETTING_DIGEST_ENABLED, "1")
            repo.set_setting(db, SETTING_DIGEST_DAY, str(f.clock.now.weekday()))
            repo.create_item(db, ItemData(name="soon", type="domain", expiry_date=date(2026, 7, 1)))  # 16 days away
            db.commit()
        # one alert for "soon" (30 day threshold crossed) plus the digest
        assert f.run().sent == 2
        body = f.hook.requests[-1]["body"]
        assert "digest" in body and "soon" in body and "cert" not in body
        assert f.run().sent == 0  # nothing more that day
        f.clock.now += timedelta(days=7)
        assert f.run().sent >= 1  # the digest again a week later
    finally:
        f.hook.close()


def test_digest_message_is_none_when_nothing_is_due(db):
    item = repo.create_item(db, ItemData(name="far", type="domain", expiry_date=date(2030, 1, 1)))
    assert build_digest([item], date(2026, 6, 15), "") is None


# --------------------------------------------------------------- renewing


def test_renew_moves_the_date_and_keeps_history(b, factory):
    iid = make_item(b)
    assert "New expiry date" in b.htmx("GET", f"/items/{iid}/renew").text
    r = b.post(f"/items/{iid}/renew", {"new_expiry": "2032-01-15"})
    assert r.status_code == 303 and r.headers["location"] == f"/items/{iid}?ok=renewed"
    page = b.get(f"/items/{iid}").text
    assert "2032-01-15" in page and "Renewal history" in page and "2031-01-15" in page
    with factory() as db:
        assert repo.get_item(db, iid).expiry_date == date(2032, 1, 15)
        assert [x.action for x in repo.list_audit(db, 10)[0]][0] == "item.renew"


@pytest.mark.parametrize("value", ["", "soon", "2030-01-01", "2031-01-15"])
def test_renew_rejects_bad_dates(b, value):
    iid = make_item(b)
    r = b.post(f"/items/{iid}/renew", {"new_expiry": value})
    assert r.status_code == 422


def test_managed_items_cannot_be_renewed(b, factory):
    with factory() as db:
        item = repo.create_item(
            db, ItemData(name="probe", type="certificate", expiry_date=date(2031, 1, 1)), "tls-probe"
        )
        db.commit()
        iid = item.id
    assert b.post(f"/items/{iid}/renew", {"new_expiry": "2032-01-01"}).status_code == 403


def test_snooze_and_unsnooze(b, factory):
    iid = make_item(b, expiry_date=(date.today() + timedelta(days=3)).isoformat())
    assert b.post(f"/items/{iid}/snooze", {"days": "7"}).status_code == 303
    assert "Alerts are snoozed until" in b.get(f"/items/{iid}").text
    with factory() as db:
        assert repo.get_item(db, iid).snoozed_until is not None
    assert b.post(f"/items/{iid}/unsnooze").status_code == 303
    assert "Alerts are snoozed until" not in b.get(f"/items/{iid}").text


# -------------------------------------------------------------------- CSV


def test_export_csv_and_formula_guard(b):
    make_item(b, name="=SUM(A1)", owner="platform", tags="web")
    make_item(b, name="plain", expiry_date="2032-02-02")
    r = b.get("/items/export.csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    lines = r.text.splitlines()
    assert lines[0].startswith("name,type,expiry_date,owner,tags")
    assert "'=SUM(A1)" in r.text and "plain" in r.text
    only = b.get("/items/export.csv?q=plain").text
    assert "plain" in only and "SUM" not in only


def test_import_csv(b, factory):
    csv = (
        "name,type,expiry_date,owner,tags,renewal_link,thresholds,notes\n"
        'a.example.com,TLS certificate,2031-05-01,Ops,"web; prod",example.com/renew,30 7,\n'
        "b.example.com,domain,2031-06-01,,,,,note\n"
    )

    def upload(text):
        return b.c.post(
            "/items/import", data={"csrf_token": b.csrf}, files={"file": ("items.csv", text.encode(), "text/csv")}
        )

    r = upload(csv)
    assert r.status_code == 200 and "Imported 2 items" in r.text
    with factory() as db:
        by = {i.name: i for i in repo.all_items(db) if i.source == "ui"}
        assert by["a.example.com"].type == "certificate" and by["a.example.com"].tags == ["prod", "web"]
        assert by["a.example.com"].renewal_link == "https://example.com/renew"
    again = upload(csv)
    assert "Imported 0 items" in again.text and "Skipped 2 duplicates" in again.text


def test_import_is_all_or_nothing(b, factory):
    bad = "name,type,expiry_date\nok,domain,2031-01-01\n,domain,2031-01-01\nlate,domain,not-a-date\n"
    r = b.c.post("/items/import", data={"csrf_token": b.csrf}, files={"file": ("x.csv", bad.encode(), "text/csv")})
    assert r.status_code == 422 and "Row 3: name" in r.text and "Row 4: expiry_date" in r.text
    with factory() as db:
        assert repo.all_items(db) == []
    nohead = b.c.post(
        "/items/import", data={"csrf_token": b.csrf}, files={"file": ("x.csv", b"a,b\n1,2\n", "text/csv")}
    )
    assert nohead.status_code == 422 and "header" in nohead.text


def test_import_needs_csrf(b):
    r = b.c.post("/items/import", files={"file": ("x.csv", b"name,expiry_date\n", "text/csv")})
    assert r.status_code == 403


# --------------------------------------------------------------- calendar


def test_calendar_feed(b):
    make_item(b, name="feed item")
    assert b.get("/settings/calendar").status_code == 200
    assert b.post("/settings/calendar").status_code == 303
    url = re.search(r'value="([^"]+/calendar/[^"]+\.ics)"', b.get("/settings/calendar").text).group(1)
    path = "/calendar/" + url.rsplit("/calendar/", 1)[1]
    anon = b.new_browser()
    r = anon.get(path)  # no sign-in needed, the token is the credential
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/calendar")
    assert "SUMMARY:Expires: feed item" in r.text
    assert anon.get("/calendar/wrong-token.ics").status_code == 404
    b.post("/settings/calendar")  # regenerate
    assert anon.get(path).status_code == 404


def test_calendar_feed_off_until_created(b):
    assert b.new_browser().get("/calendar/anything.ics").status_code == 404


# ----------------------------------------------- digest, audit, health, nav


def test_digest_settings_roundtrip(b, factory):
    assert "Weekly digest" in b.get("/settings").text
    assert b.post("/settings/digest", {"enabled": "on", "day": "4"}).status_code == 303
    with factory() as db:
        assert repo.get_setting(db, SETTING_DIGEST_ENABLED) == "1" and repo.get_setting(db, SETTING_DIGEST_DAY) == "4"
    page = b.get("/settings").text
    assert re.search(r'<option value="4" selected>Friday', page)


def test_audit_log_records_and_is_admin_only(b, factory):
    make_item(b, name="audited")
    page = b.get("/settings/audit").text
    assert "item.create" in page and "audited" in page and "login" in page
    add_user(factory, "bob", "user")
    bob = b.new_browser()
    bob.post("/login", {"username": "bob", "password": PASSWORD})
    assert bob.get("/settings/audit").status_code == 403
    assert bob.get("/settings/health").status_code == 403


def test_health_page(b):
    r = b.get("/settings/health")
    assert r.status_code == 200 and "Scheduler" in r.text and "Notification channels" in r.text


def test_channel_owner_filter_is_saved(b, factory):
    form = {
        "kind": "webhook", "name": "hook", "enabled": "on", "webhook_url": "https://hooks.example.com/x",
        "owners": "Payments;  Identity ,",
    }  # fmt: skip
    assert b.post("/settings/channels", form).status_code == 303
    with factory() as db:
        assert repo.list_channels(db)[0].config["owners"] == "Payments, Identity"
    assert "Payments, Identity" in b.get("/settings/channels/1/edit").text


# ------------------------------------------------- items list: sort, filters


def test_sort_by_owner_and_header_links(b):
    make_item(b, name="zzitem", owner="zed")
    make_item(b, name="aaitem", owner="amy")
    page = b.get("/items?sort=owner").text
    assert page.index("aaitem") < page.index("zzitem")
    assert 'aria-sort="ascending"' in page and "sort=-owner" in page
    desc = b.get("/items?sort=-owner").text
    assert desc.index("zzitem") < desc.index("aaitem")


def test_saved_filters_are_per_user(b, factory):
    make_item(b, name="prod thing", tags="prod")
    r = b.post("/items/filters", {"name": "Prod only", "query": "tag=prod&evil=1&page=9"})
    assert r.status_code == 303 and "tag=prod" in r.headers["location"] and "evil" not in r.headers["location"]
    page = b.get("/items").text
    assert "Prod only" in page and "tag=prod" in page
    with factory() as db:
        fid = repo.list_saved_filters(db, 1)[0].id
    add_user(factory, "bob", "user")
    bob = b.new_browser()
    bob.post("/login", {"username": "bob", "password": PASSWORD})
    assert "Prod only" not in bob.get("/items").text
    bob.post(f"/items/filters/{fid}/delete")  # cannot delete someone else's filter
    with factory() as db:
        assert len(repo.list_saved_filters(db, 1)) == 1
    b.post(f"/items/filters/{fid}/delete")
    assert "Prod only" not in b.get("/items").text


def test_item_form_has_quick_dates_and_tag_suggestions(b):
    make_item(b, tags="payments")
    html = b.htmx("GET", "/items/new").text
    assert 'data-add-days="30"' in html and "More options" in html and 'data-add-tag="payments"' in html


def test_renewal_link_without_scheme_is_accepted(b, factory):
    iid = make_item(b, renewal_link="example.com/renew")
    with factory() as db:
        assert repo.get_item(db, iid).renewal_link == "https://example.com/renew"


# ---------------------------------------------------------------- sessions


def test_sessions_list_and_revoke(b, factory):
    other = b.new_browser()
    assert other.c.post(
        "/login", data={"username": "admin", "password": PASSWORD, "csrf_token": (other.get("/login"), other.csrf)[1]},
        headers={"user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/120 Safari/537"},
    ).status_code == 303  # fmt: skip
    page = b.get("/account").text
    assert "This device" in page and "Chrome on Windows" in page
    with factory() as db:
        ids = [s.token_hash for s in repo.list_user_sessions(db, 1)]
    assert len(ids) == 2
    current = [i for i in ids if i == hash_token(b.c.cookies.get("__Host-expirivo_session"))][0]
    assert b.post(f"/account/sessions/{current}/revoke").status_code == 400
    victim = next(i for i in ids if i != current)
    assert b.post(f"/account/sessions/{victim}/revoke").status_code == 303
    assert other.get("/").status_code == 303  # signed out
    assert b.get("/").status_code == 200


def test_sign_out_all_other_devices(b):
    other = b.new_browser()
    other.post("/login", {"username": "admin", "password": PASSWORD})
    assert b.post("/account/sessions/revoke-others").status_code == 303
    assert other.get("/").status_code == 303 and b.get("/").status_code == 200


# --------------------------------------------------------------- two-factor


def enable_2fa(b, factory) -> tuple[str, list[str]]:
    assert b.post("/account/2fa/start").status_code == 303
    page = b.get("/account/2fa").text
    assert "<svg" in page
    secret = re.search(r'<code class="token">([A-Z2-7]+)</code>', page).group(1)
    r = b.post("/account/2fa/enable", {"code": totp._code(secret, int(time.time() // 30))})
    assert r.status_code == 200 and "recovery codes" in r.text.lower()
    return secret, re.findall(r"<code>([0-9a-f]{5}-[0-9a-f]{5})</code>", r.text)


def test_two_factor_setup_and_login(b, factory):
    secret, codes = enable_2fa(b, factory)
    assert len(codes) == 8
    with factory() as db:
        assert repo.get_user_by_username(db, "admin").totp_enabled
    fresh = b.new_browser()
    r = fresh.post("/login", {"username": "admin", "password": PASSWORD})
    assert r.status_code == 303 and r.headers["location"] == "/login/2fa" and not fresh.signed_in
    assert fresh.get("/").headers["location"] == "/login"  # no session before the code
    bad = fresh.post("/login/2fa", {"code": "000000"})
    assert bad.status_code == 401 and not fresh.signed_in
    step = int(time.time() // 30)
    with factory() as db:
        last = repo.get_user_by_username(db, "admin").totp_last_step
    code = next(totp._code(secret, s) for s in (step + 1, step, step - 1) if s > last)
    ok = fresh.post("/login/2fa", {"code": code})
    assert ok.status_code == 303 and fresh.signed_in and fresh.get("/").status_code == 200
    # the same code cannot be used again
    again = b.new_browser()
    again.post("/login", {"username": "admin", "password": PASSWORD})
    assert again.post("/login/2fa", {"code": code}).status_code == 401


def test_recovery_code_works_once(b, factory):
    _, codes = enable_2fa(b, factory)
    one = b.new_browser()
    one.post("/login", {"username": "admin", "password": PASSWORD})
    assert one.post("/login/2fa", {"code": codes[0]}).status_code == 303 and one.signed_in
    two = b.new_browser()
    two.post("/login", {"username": "admin", "password": PASSWORD})
    assert two.post("/login/2fa", {"code": codes[0]}).status_code == 401
    assert two.post("/login/2fa", {"code": codes[1]}).status_code == 303


def test_two_factor_attempts_are_rate_limited(b, factory):
    enable_2fa(b, factory)
    fresh = b.new_browser()
    fresh.post("/login", {"username": "admin", "password": PASSWORD})
    for _ in range(5):
        assert fresh.post("/login/2fa", {"code": "111111"}).status_code == 401
    assert fresh.post("/login/2fa", {"code": "111111"}).status_code == 429


def test_login_2fa_page_needs_a_pending_login(b):
    assert b.new_browser().get("/login/2fa").headers["location"] == "/login"


def test_enable_rejects_a_wrong_code(b):
    b.post("/account/2fa/start")
    r = b.post("/account/2fa/enable", {"code": "123456"})
    assert r.status_code == 422 and "not correct" in r.text


def test_disable_needs_the_password(b, factory):
    enable_2fa(b, factory)
    assert b.post("/account/2fa/disable", {"current_password": "wrong wrong wrong"}).status_code == 403
    assert b.post("/account/2fa/disable", {"current_password": PASSWORD}).status_code == 303
    fresh = b.new_browser()
    assert fresh.post("/login", {"username": "admin", "password": PASSWORD}).headers["location"] == "/"


def test_admin_can_reset_two_factor(b, factory):
    add_user(factory, "bob", "user")
    bob = b.new_browser()
    bob.post("/login", {"username": "bob", "password": PASSWORD})
    enable_2fa(bob, factory)
    with factory() as db:
        bob_id = repo.get_user_by_username(db, "bob").id
    assert b.post(f"/settings/users/{bob_id}/2fa/reset").status_code == 303
    with factory() as db:
        assert not repo.get_user_by_username(db, "bob").totp_enabled
    assert bob.post(f"/settings/users/{bob_id}/2fa/reset").status_code == 403  # not an admin


def test_calendar_link_can_be_deleted(b):
    assert b.post("/settings/calendar").status_code == 303
    page = b.get("/settings/calendar").text
    url = re.search(r'value="([^"]+/calendar/[^"]+\.ics)"', page).group(1)
    path = "/calendar/" + url.rsplit("/calendar/", 1)[1]
    anon = b.new_browser()
    assert anon.get(path).status_code == 200
    assert b.post("/settings/calendar/delete").status_code == 303
    assert anon.get(path).status_code == 404
    assert "No link has been created yet" in b.get("/settings/calendar").text
    assert b.post("/settings/calendar/delete").status_code == 303  # deleting twice is harmless


# ------------------------------------------------ search, bulk actions, dashboard


def _owner_of(b, iid):
    with b.factory() as db:
        return repo.get_item(db, iid).owner


def test_search_json_and_palette(b):
    make_item(b, name="Payments certificate")
    make_item(b, name="Other thing")
    rows = b.get("/search.json?q=payments").json()
    assert [r["name"] for r in rows] == ["Payments certificate"]
    assert rows[0]["url"].startswith("/items/") and rows[0]["when"]
    assert b.get("/search.json?q=").json() == []
    assert b.new_browser().get("/search.json?q=payments").status_code in (302, 303, 401)
    page = b.get("/").text
    assert 'id="palette"' in page and 'id="palette-open"' in page
    assert 'href="/sources"' in page


def test_bulk_snooze_owner_and_delete(b):
    one, two = make_item(b, name="bulk one"), make_item(b, name="bulk two")
    r = b.post("/items/bulk", {"ids": [one, two], "action": "snooze7", "return_to": "/items?q=bulk"})
    assert r.status_code == 303 and r.headers["location"].startswith("/items?q=bulk&ok=bulksnoozed")
    with b.factory() as db:
        assert repo.get_item(db, one).snoozed_until is not None
    b.post("/items/bulk", {"ids": [one, two], "action": "unsnooze"})
    with b.factory() as db:
        assert repo.get_item(db, one).snoozed_until is None
    b.post("/items/bulk", {"ids": [one, two], "action": "owner", "owner": "  Platform   team "})
    assert _owner_of(b, one) == "Platform team" and _owner_of(b, two) == "Platform team"
    b.post("/items/bulk", {"ids": [one], "action": "delete"})  # active items are not deleted directly
    with b.factory() as db:
        assert repo.get_item(db, one) is not None
    b.post("/items/bulk", {"ids": [one], "action": "archive"})
    r = b.post("/items/bulk", {"ids": [one], "action": "delete"})
    assert r.headers["location"].endswith("ok=bulkdeleted")
    with b.factory() as db:
        assert repo.get_item(db, one) is None and repo.get_item(db, two) is not None


def test_bulk_edge_cases(b):
    one = make_item(b, name="edge one")
    assert b.post("/items/bulk", {"action": "delete"}).headers["location"].endswith("ok=bulknone")
    assert b.post("/items/bulk", {"ids": [one], "action": "explode"}).status_code == 400
    # an off-site or unrelated return address falls back to the item list
    r = b.post("/items/bulk", {"ids": [one], "action": "unsnooze", "return_to": "https://evil.example/items"})
    assert r.headers["location"].startswith("/items?") and "evil" not in r.headers["location"]
    r = b.post("/items/bulk", {"ids": [one], "action": "unsnooze", "return_to": "//evil.example/x"})
    assert r.headers["location"].startswith("/items?") and "evil" not in r.headers["location"]
    r = b.post("/items/bulk", {"ids": [999999], "action": "unsnooze"})  # unknown ids are skipped
    assert r.status_code == 303


def test_bulk_delete_needs_admin(b, factory):
    one = make_item(b, name="keep me")
    add_user(factory, "viewer", "user")
    v = Browser(factory)
    assert v.post("/login", {"username": "viewer", "password": PASSWORD}).status_code == 303
    assert v.post("/items/bulk", {"ids": [one], "action": "delete"}).status_code == 403
    assert v.post("/items/bulk", {"ids": [one], "action": "snooze7"}).status_code == 303
    with factory() as db:
        assert repo.get_item(db, one) is not None


def test_items_page_has_bulk_controls(b):
    make_item(b, name="selectable")
    page = b.get("/items").text
    assert 'id="bulk-form"' in page and "data-bulk-all" in page and 'name="ids"' in page and 'id="bulkbar"' in page
    assert 'value="archive"' in page


def test_expiry_summary_counts(b):
    t = date(2026, 6, 15)
    make_item(b, name="in month", expiry_date="2026-06-30")
    make_item(b, name="next month", expiry_date="2026-07-10")
    make_item(b, name="far", expiry_date="2030-01-01")
    make_item(b, name="past", expiry_date="2026-03-01")
    with b.factory() as db:
        s = repo.expiry_summary(db, t)
    counts = [n for _, n in s["months"]]
    assert len(counts) == 6 and counts[0] >= 1 and counts[1] >= 1
    assert s["later"] >= 1 and s["earlier"] >= 1
    assert sum(n for _, n in s["types"]) == 4
    assert s["months"][0][0] == date(2026, 6, 1) and s["months"][-1][0] == date(2026, 11, 1)


def test_bulk_owner_is_cut_to_the_column_length(b, factory):
    one = make_item(b, name="long owner")
    b.post("/items/bulk", {"ids": [one], "action": "owner", "owner": "x" * 150})
    with factory() as db:
        assert repo.get_item(db, int(one)).owner == "x" * 100
