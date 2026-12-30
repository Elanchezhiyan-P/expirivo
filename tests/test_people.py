"""Owners as people, My items, alert history, rich webhook messages, renewal cost, archive and the viewer role."""

from __future__ import annotations

import re
from datetime import UTC, date, datetime

import pytest

from expirivo import constants as c
from expirivo import notify, repo
from expirivo.repo import ItemData
from expirivo.scheduler import SETTING_OWNER_EMAILS, Scheduler
from expirivo.secretbox import Box
from tests.test_notify import FakeSmtp
from tests.test_web import ITEM, add_user
from tests.webutil import PASSWORD, Browser

BOX = Box(bytes(32))


@pytest.fixture
def b(factory):
    br = Browser(factory)
    br.setup_and_login()
    return br


def make_item(b, **over) -> int:
    r = b.post("/items", {**ITEM, **over})
    assert r.status_code == 303, r.text
    return int(r.headers["location"].split("?")[0].rsplit("/", 1)[1])


def viewer_browser(factory, name: str = "viewer") -> Browser:
    add_user(factory, name, c.ROLE_VIEWER)
    v = Browser(factory)
    assert v.post("/login", {"username": name, "password": PASSWORD}).status_code == 303
    return v


# ------------------------------------------------------- owners as people


def test_owner_email_validated_and_filled_from_user(b, factory):
    with factory() as db:
        repo.create_user(db, "dana", "dana@example.com", "x", c.ROLE_USER)
        db.commit()
    iid = make_item(b, owner="dana")  # no email typed: taken from the user
    with factory() as db:
        assert repo.get_item(db, iid).owner_email == "dana@example.com"
    bad = b.post("/items", {**ITEM, "name": "bad mail", "owner_email": "not an email"})
    assert bad.status_code == 422 and "valid email" in bad.text


def test_my_items_matches_owner_name_or_email(b, factory):
    mine = make_item(b, name="mine by name", owner="admin")
    by_mail = make_item(b, name="mine by mail", owner="Platform", owner_email="boss@example.com")
    other = make_item(b, name="someone elses", owner="Other")
    with factory() as db:
        user = repo.get_user_by_username(db, "admin")
        user.email = "boss@example.com"
        db.commit()
    page = b.get("/items?mine=1").text
    assert "mine by name" in page and "mine by mail" in page and "someone elses" not in page
    assert mine and by_mail and other
    assert "someone elses" in b.get("/items").text


def test_owner_gets_an_email_once_and_can_be_switched_off(factory, monkeypatch):
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSmtp)
    FakeSmtp.sent = []
    cfg = {"host": "smtp.test", "port": "25", "security": "none", "from": "a@example.com", "to": "ops@example.com"}
    with factory() as db:
        repo.create_channel(db, "mail", "smtp", cfg, "", True)
        repo.create_item(
            db,
            ItemData(
                name="cert",
                type="certificate",
                expiry_date=date(2026, 6, 20),
                owner="Dana",
                owner_email="Dana@Example.com",
            ),
        )
        db.commit()
    clock = lambda: datetime(2026, 6, 15, 9, 0, tzinfo=UTC)  # noqa: E731
    sched = Scheduler(factory, BOX, clock=clock, allow_private=True)
    assert sched.run_once().sent == 2  # the channel and the owner
    recipients = sorted(sorted(r) for _, _, r in FakeSmtp.sent)
    assert recipients == [["Dana@Example.com"], ["ops@example.com"]]
    assert sched.run_once().sent == 0  # nothing is resent
    with factory() as db:
        assert sorted(a.recipient for a in repo.list_alerts(db, 1)) == ["", "dana@example.com"]
        repo.set_setting(db, SETTING_OWNER_EMAILS, "0")
        repo.get_item(db, 1).expiry_date = date(2026, 6, 16)  # a new expiry date resets alerts
        db.commit()
    FakeSmtp.sent = []
    assert sched.run_once().sent == 1 and len(FakeSmtp.sent) == 1  # only the channel now


def test_owner_email_setting_route(b, factory):
    assert b.post("/settings/owner-emails", {}).status_code == 303
    with factory() as db:
        assert repo.get_setting(db, SETTING_OWNER_EMAILS) == "0"
    b.post("/settings/owner-emails", {"enabled": "on"})
    with factory() as db:
        assert repo.get_setting(db, SETTING_OWNER_EMAILS) == "1"
    assert "Email item owners" in b.get("/settings").text


# ----------------------------------------------------------- alert history


def test_alert_history_page(b, factory):
    iid = make_item(b, name="history item")
    with factory() as db:
        ch = repo.create_channel(db, "ops-hook", "webhook", {}, "", True)
        item = repo.get_item(db, iid)
        repo.record_alert(db, iid, 7, item.expiry_date, ch.id, c.ALERT_SENT)
        repo.record_alert(db, iid, 1, item.expiry_date, ch.id, c.ALERT_FAILED, "HTTP 500")
        repo.record_alert(db, iid, 30, item.expiry_date, ch.id, c.ALERT_SENT, recipient="dana@example.com")
        db.commit()
    page = b.get("/settings/alerts").text
    assert "history item" in page and "ops-hook" in page and "dana@example.com" in page and "HTTP 500" in page
    failed = b.get("/settings/alerts?status=failed").text
    assert "HTTP 500" in failed and "dana@example.com" not in failed
    sent = b.get("/settings/alerts?status=sent").text
    assert "HTTP 500" not in sent and "dana@example.com" in sent
    assert b.get("/settings/alerts?page=abc").status_code == 200


def test_alert_history_needs_admin(factory, b):
    add_user(factory, "bob", c.ROLE_USER)
    u = Browser(factory)
    u.post("/login", {"username": "bob", "password": PASSWORD})
    assert u.get("/settings/alerts").status_code == 403


# --------------------------------------------------- Slack and Teams cards


MSG = notify.Message(
    subject="[Expirivo] cert expires in 5 day(s)",
    body="b",
    item_id=7,
    item_name="cert",
    item_type="certificate",
    owner="Dana",
    expiry_date="2026-06-20",
    days_left=5,
    link="https://x.example/items/7",
)


def test_webhook_flavor_from_host():
    assert notify.webhook_flavor("https://hooks.slack.com/services/T/B/x") == "slack"
    assert notify.webhook_flavor("https://acme.webhook.office.com/webhookb2/x") == "teams"
    assert notify.webhook_flavor("https://prod-12.westus.logic.azure.com/workflows/x") == "teams"
    assert notify.webhook_flavor("https://chat.example.com/hook") == "generic"


def test_slack_payload_has_blocks_and_buttons():
    p = notify.WebhookNotifier("https://hooks.slack.com/services/T/B/x", False).payload(MSG)
    assert p["text"] == MSG.subject
    kinds = [blk["type"] for blk in p["blocks"]]
    assert kinds == ["header", "section", "actions"]
    urls = [e["url"] for e in p["blocks"][2]["elements"]]
    assert urls == ["https://x.example/items/7", "https://x.example/items/7/renew"]
    assert any("Dana" in f["text"] for f in p["blocks"][1]["fields"])


def test_teams_payload_is_an_adaptive_card():
    p = notify.WebhookNotifier("https://acme.webhook.office.com/webhookb2/x", False).payload(MSG)
    card = p["attachments"][0]["content"]
    assert p["type"] == "message" and card["type"] == "AdaptiveCard"
    assert {f["title"] for f in card["body"][1]["facts"]} == {"Type", "Owner", "Expires", "When"}
    assert [a["title"] for a in card["actions"]] == ["Open", "Renew"]


def test_generic_payload_is_unchanged_and_digest_has_no_buttons():
    g = notify.WebhookNotifier("https://chat.example.com/hook", False).payload(MSG)
    assert g["name"] == "cert" and g["url"] == MSG.link and "blocks" not in g
    digest = notify.Message(subject="Weekly digest", body="- a\n- b", event="digest", link="https://x.example")
    slack = notify.WebhookNotifier("https://hooks.slack.com/services/T/B/x", False).payload(digest)
    assert [blk["type"] for blk in slack["blocks"]] == ["header", "section", "actions"]
    assert [e["text"]["text"] for e in slack["blocks"][2]["elements"]] == ["Open"]  # no Renew for a digest


# ----------------------------------------------------------- renewal cost


def test_cost_is_stored_in_minor_units_and_shown(b, factory):
    iid = make_item(b, name="costly", cost="1,200.50", currency="eur")
    with factory() as db:
        item = repo.get_item(db, iid)
        assert (item.cost_minor, item.currency, item.cost_text) == (120050, "EUR", "1,200.50 EUR")
    assert "1,200.50 EUR" in b.get(f"/items/{iid}").text
    form = b.htmx("GET", f"/items/{iid}/edit").text
    assert 'value="1200.50"' in form and 'value="EUR"' in form


def test_cost_validation(b):
    assert "Enter an amount" in b.post("/items", {**ITEM, "cost": "abc", "currency": "USD"}).text
    assert "Choose a currency" in b.post("/items", {**ITEM, "cost": "10"}).text
    assert "3 letter" in b.post("/items", {**ITEM, "cost": "10", "currency": "DOLLARS"}).text
    ok = b.post("/items", {**ITEM, "name": "free", "cost": "", "currency": "usd"})
    assert ok.status_code == 303  # no cost: the currency is dropped


def test_dashboard_adds_up_spend_per_currency(b, factory):
    make_item(b, name="a", expiry_date="2026-07-01", cost="100", currency="USD")
    make_item(b, name="b", expiry_date="2026-08-01", cost="50.50", currency="USD")
    make_item(b, name="c", expiry_date="2026-12-01", cost="20", currency="EUR")
    make_item(b, name="d", expiry_date="2028-01-01", cost="999", currency="USD")  # beyond a year
    with factory() as db:
        s = repo.expiry_summary(db, date(2026, 6, 15))
    assert dict(s["spend_year"]) == {"EUR": 2000, "USD": 15050}
    assert dict(s["spend_90"]) == {"USD": 15050}
    page = b.get("/").text
    assert "Renewal spend" in page and "150.50" in page and "20.00" in page


def test_cost_round_trips_through_csv(b):
    make_item(b, name="csv cost", cost="12.5", currency="GBP", owner_email="o@example.com")
    out = b.get("/items/export.csv").text
    assert "owner_email,cost,currency,source" in out and "o@example.com,12.50,GBP,ui" in out


# -------------------------------------------------------- archive, duplicate


def test_archive_hides_pauses_and_restores(b, factory):
    iid = make_item(b, name="to archive")
    assert b.post(f"/items/{iid}/archive").headers["location"] == "/items?ok=archived"
    assert "to archive" not in b.get("/items").text
    assert "to archive" in b.get("/items?archived=1").text
    with factory() as db:
        assert repo.all_items(db) == []  # no alerts, calendar or digest for archived items
    detail = b.get(f"/items/{iid}").text
    assert "archived" in detail.lower() and "Restore" in detail and "Delete permanently" in detail
    assert b.post(f"/items/{iid}/restore").status_code == 303
    assert "to archive" in b.get("/items").text


def test_archived_items_leave_the_dashboard_and_counts(b, factory):
    iid = make_item(b, name="gone soon", expiry_date="2026-06-16")
    b.post(f"/items/{iid}/archive")
    with factory() as db:
        counts = repo.status_counts(db, date(2026, 6, 15))
        assert sum(counts.values()) == 0
        assert repo.expiry_summary(db, date(2026, 6, 15))["types"] == []


def test_bulk_archive_and_restore(b):
    one = make_item(b, name="bulk a")
    b.post("/items/bulk", {"ids": [one], "action": "archive"})
    assert "bulk a" in b.get("/items?archived=1").text
    b.post("/items/bulk", {"ids": [one], "action": "restore"})
    assert "bulk a" in b.get("/items").text and "bulk a" not in b.get("/items?archived=1").text


def test_duplicate_prefills_the_new_item_form(b):
    iid = make_item(b, name="original", owner="Dana", tags="web", cost="10", currency="USD")
    form = b.htmx("GET", f"/items/new?copy={iid}").text
    assert 'value="original (copy)"' in form and 'value="Dana"' in form and 'action="/items"' in form
    assert b.htmx("GET", "/items/new?copy=99999").status_code == 200  # an unknown source gives an empty form


# ------------------------------------------------------------ viewer role


def test_viewer_can_read_but_not_change(b, factory):
    iid = make_item(b, name="read me")
    v = viewer_browser(factory)
    page = v.get("/items").text
    assert "read me" in page and 'href="/items/new"' not in page and 'id="bulk-form"' in page
    assert "bulkbar" not in page and 'name="ids"' not in page
    detail = v.get(f"/items/{iid}").text
    assert "read me" in detail and f"/items/{iid}/archive" not in detail and f"/items/{iid}/edit" not in detail
    assert f"/items/{iid}/renew" not in detail
    assert v.get("/items/new").status_code == 403
    assert v.get(f"/items/{iid}/edit").status_code == 403
    assert v.post("/items", {**ITEM, "name": "nope"}).status_code == 403
    assert v.post(f"/items/{iid}/archive").status_code == 403
    assert v.post(f"/items/{iid}/snooze", {"days": "7"}).status_code == 403
    assert v.post("/items/bulk", {"ids": [iid], "action": "snooze7"}).status_code == 403
    assert v.get("/items/import").status_code == 403
    assert v.get("/items/export.csv").status_code == 200
    assert v.get("/settings").status_code == 403
    assert v.get("/").status_code == 200 and v.get("/account").status_code == 200


def test_admin_can_set_the_viewer_role(b, factory):
    add_user(factory, "carol", c.ROLE_USER)
    with factory() as db:
        uid = repo.get_user_by_username(db, "carol").id
    assert b.post(f"/settings/users/{uid}/role", {"role": "viewer"}).status_code == 303
    with factory() as db:
        assert repo.get_user(db, uid).role == "viewer"
    assert b.post(f"/settings/users/{uid}/role", {"role": "boss"}).status_code == 400
    assert "Viewer (read only)" in b.get("/settings/users").text
    created = b.post(
        "/settings/users",
        {
            "first_name": "Dave",
            "username": "dave",
            "email": "dave@gmail.com",
            "role": "viewer",
            "password": PASSWORD,
            "confirm": PASSWORD,
        },
    )
    assert created.status_code == 303
    assert re.search(r"Viewer", b.get("/settings/users").text)


# ------------------------------------------------- board, calendar, bento home


def test_board_view_groups_items_by_urgency(b):
    make_item(b, name="old one", expiry_date="2026-06-01")
    make_item(b, name="this week", expiry_date="2026-06-18")
    make_item(b, name="this month", expiry_date="2026-07-01")
    make_item(b, name="far away", expiry_date="2027-01-01")
    page = b.get("/items?view=board").text
    for lane in ("lane-overdue", "lane-week", "lane-month", "lane-later"):
        assert lane in page
    assert page.index("old one") < page.index("this week") < page.index("this month") < page.index("far away")
    assert 'class="ring ring-expired"' in page and "data-greeting" not in page
    frag = b.htmx("GET", "/items?view=board").text
    assert 'id="items-table"' in frag and "lane-week" in frag and "<html" not in frag
    assert (
        "old one" in b.get("/items?view=board&q=old").text and "far away" not in b.get("/items?view=board&q=old").text
    )
    assert 'class="lane ' not in b.get("/items").text  # the list view stays the default


def test_calendar_shows_month_and_day_panel(b):
    make_item(b, name="june item", expiry_date="2026-06-20")
    make_item(b, name="july item", expiry_date="2026-07-04")
    page = b.get("/schedule").text  # the test clock is 2026-06-15
    assert "June 2026" in page and "june item" in page and "cal-grid" in page
    nxt = b.get("/schedule?m=2026-07&d=2026-07-04").text
    assert "July 2026" in nxt and "july item" in nxt and "1 item expires this day" in nxt
    assert "Nothing expires this day" in b.get("/schedule?m=2026-06&d=2026-06-16").text
    assert b.get("/schedule?m=garbage&d=nope").status_code == 200  # bad input falls back to today
    assert b.get("/schedule?m=1800-01").status_code == 200


def test_calendar_is_open_to_viewers_without_edit_buttons(b, factory):
    iid = make_item(b, name="visible", expiry_date="2026-06-20")
    v = viewer_browser(factory, "cal-viewer")
    page = v.get("/schedule?d=2026-06-20").text
    assert "visible" in page and f"/items/{iid}/renew" not in page


def test_home_lists_what_needs_attention(b):
    make_item(b, name="overdue one", expiry_date="2026-06-01")
    make_item(b, name="this week", expiry_date="2026-06-16", owner="Dana")
    make_item(b, name="far away", expiry_date="2027-03-01")
    page = b.get("/").text  # the test clock is 2026-06-15
    attention = page.split('class="attn-rows"')[1].split("</ul>")[0]
    assert attention.index("overdue one") < attention.index("this week") and "far away" not in attention
    assert "Dana" in attention and "env-filter" not in page


def test_home_filters_by_environment(b):
    make_item(b, name="live key", expiry_date="2026-06-16", attr_environment="Production")
    make_item(b, name="test key", expiry_date="2026-06-16", attr_environment="Staging")
    page = b.get("/?env=Staging").text
    assert "env-filter" in page and "test key" in page and "live key" not in page
    assert "live key" in b.get("/?env=nonsense").text


def test_ssh_key_items_keep_where_they_live(b, factory):
    iid = make_item(b, name="deploy key", type="ssh_key", attr_server="build-01", attr_location="Kubernetes")
    with factory() as db:
        assert repo.get_item(db, iid).attrs == {"server": "build-01", "location": "Kubernetes"}
    assert "Kubernetes" in b.get(f"/items/{iid}").text


def test_sources_page_is_for_administrators(b):
    page = b.get("/sources").text
    assert "TLS certificates" in page and "Self-hosted" in page


def test_empty_home_renders(b):
    assert "Nothing is being tracked yet" in b.get("/").text


def test_owner_names_resolve_to_a_users_email():
    assert repo.owner_key_matches("Dana Smith", "dsmith", "dana.smith@example.com")
    assert repo.owner_key_matches("  DSMITH ", "dsmith", "x@example.com")
    assert repo.owner_key_matches("dana.smith@example.com", "dsmith", "dana.smith@example.com")
    assert not repo.owner_key_matches("Platform team", "dsmith", "dana.smith@example.com")
    assert not repo.owner_key_matches("", "dsmith", "dana.smith@example.com")


def test_alert_goes_to_the_assigned_user_even_without_a_stored_owner_email(factory, monkeypatch):
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSmtp)
    FakeSmtp.sent = []
    cfg = {"host": "smtp.test", "port": "25", "security": "none", "from": "a@example.com", "to": "ops@example.com"}
    with factory() as db:
        repo.create_user(db, "elan", "elanchezhiyan.p@example.com", "x", c.ROLE_ADMIN)
        repo.create_channel(db, "mail", "smtp", cfg, "", True)
        repo.create_item(
            db, ItemData(name="site", type="domain", expiry_date=date(2026, 6, 16), owner="Elanchezhiyan P")
        )
        db.commit()
    sched = Scheduler(factory, BOX, clock=lambda: datetime(2026, 6, 15, 9, 0, tzinfo=UTC), allow_private=True)
    assert sched.run_once().sent == 2
    assert sorted(sorted(r) for _, _, r in FakeSmtp.sent) == [["elanchezhiyan.p@example.com"], ["ops@example.com"]]
    assert sched.run_once().sent == 0  # once per alert


def test_saving_an_item_fills_the_owner_email_from_the_matching_user(b, factory):
    with factory() as db:
        repo.create_user(db, "dana", "dana.smith@example.com", "x", c.ROLE_USER)
        db.commit()
    iid = make_item(b, owner="Dana Smith")
    with factory() as db:
        assert repo.get_item(db, iid).owner_email == "dana.smith@example.com"
    assert "No email channel yet" in b.get("/settings").text


# ----------------------------------------------------- type specific fields


def test_each_type_has_its_own_fields_in_the_form(b):
    html = b.htmx("GET", "/items/new").text
    for key in ("host", "registrar", "service", "vendor", "contract_no", "billing"):
        assert f'name="attr_{key}"' in html
    assert 'data-for="certificate"' in html and 'data-for="other"' in html
    # only the chosen type's group is enabled
    assert html.count("hidden disabled") >= 6


def test_type_details_are_saved_shown_and_edited(b, factory):
    iid = make_item(
        b,
        type="subscription",
        name="Slack",
        attr_vendor="Slack Technologies",
        attr_billing="Yearly",
        attr_auto_renew="Yes",
        attr_host="ignored for this type",
    )
    with factory() as db:
        attrs = repo.get_item(db, iid).attrs
    assert attrs == {"vendor": "Slack Technologies", "billing": "Yearly", "auto_renew": "Yes"}  # only its own fields
    page = b.get(f"/items/{iid}").text
    assert "Vendor" in page and "Slack Technologies" in page and "Billing cycle" in page and "Yearly" in page
    form = b.htmx("GET", f"/items/{iid}/edit").text
    assert 'value="Slack Technologies"' in form
    b.post(
        f"/items/{iid}", {**ITEM, "type": "subscription", "name": "Slack", "attr_vendor": "Slack", "attr_billing": ""}
    )
    with factory() as db:
        assert repo.get_item(db, iid).attrs == {"vendor": "Slack"}


def test_changing_the_type_drops_the_old_types_details(b, factory):
    iid = make_item(b, type="domain", name="x.com", attr_registrar="Namecheap")
    b.post(f"/items/{iid}", {**ITEM, "type": "certificate", "name": "x.com", "attr_host": "x.com"})
    with factory() as db:
        assert repo.get_item(db, iid).attrs == {"host": "x.com"}


def test_choice_fields_reject_unknown_values(b):
    r = b.post("/items", {**ITEM, "type": "api_key", "attr_environment": "Moon base"})
    assert r.status_code == 422 and "Choose one of" in r.text


def test_owner_is_on_the_main_form_and_cost_is_optional(b):
    main, more = b.get("/items/new").text.split('<details class="more"')
    assert 'name="cost"' in more and 'name="currency"' in more
    for name in ("owner", "owner_email"):
        assert f'name="{name}"' in main


def test_owner_by_name_and_default_currency(factory):
    b = Browser(factory)
    b.setup_and_login("admin")
    saved = b.post(
        "/account/profile", {"email": "admin@gmail.com", "first_name": "Asha", "last_name": "Kumar", "currency": "inr"}
    )
    assert saved.status_code == 303
    form = b.get("/items/new").text
    assert 'value="Asha Kumar" label="You"' in form and 'value="INR" selected' in form
    free = make_item(b, name="no cost", owner="asha kumar", currency="INR")
    paid = make_item(b, name="with cost", cost="100", currency="INR")
    with factory() as db:
        assert repo.get_item(db, free).owner_email == "admin@gmail.com"
        assert repo.get_item(db, free).currency == ""  # the offered default is not stored on its own
        assert repo.get_item(db, paid).currency == "INR"
    assert "no cost" in b.get("/items?mine=1").text
    assert b.post("/account/profile", {"email": "admin@gmail.com", "currency": "rupees"}).status_code == 422
