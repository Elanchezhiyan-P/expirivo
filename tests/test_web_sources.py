from datetime import date

import pytest

from expirivo import repo
from expirivo.repo import ItemData

from .webutil import PASSWORD, Browser


@pytest.fixture
def admin(factory):
    b = Browser(factory)
    b.setup_and_login()
    return b


def test_probes_page_validation_create_and_admin_only(admin):
    page = admin.get("/settings/probes")
    assert page.status_code == 200 and "Nothing here yet" in page.text
    r = admin.post("/settings/probes", {"value": "example.com"})
    assert r.status_code == 422 and "use host:port" in r.text
    assert (
        admin.post("/settings/probes", {"value": "Example.com:443", "owner": "ops", "tags": "Prod"}).status_code == 303
    )
    r = admin.post("/settings/probes", {"value": "example.com:443"})
    assert r.status_code == 422 and "already exists" in r.text
    listing = admin.get("/settings/probes").text
    assert "example.com:443" in listing and "not yet" in listing  # stored lower-cased, not probed yet

    bob_form = {"first_name": "Bob", "username": "bob", "email": "bob@gmail.com", "role": "user"}
    admin.post("/settings/users", {**bob_form, "password": PASSWORD, "confirm": PASSWORD})
    bob = admin.new_browser()
    bob.get("/login")
    bob.post("/login", {"username": "bob", "password": PASSWORD})
    assert bob.get("/settings/probes").status_code == 403
    assert bob.post("/settings/probes", {"value": "evil.example:443"}).status_code == 403
    assert bob.post("/settings/probes/1/delete").status_code == 403
    assert admin.post("/settings/probes/1/delete").status_code == 303


def test_domains_page_uses_the_rdap_kind(admin, factory):
    assert "Domains (RDAP)" in admin.get("/settings/domains").text
    r = admin.post("/settings/domains", {"value": "https://example.com/x"})
    assert r.status_code == 422 and "enter a domain name" in r.text
    assert admin.post("/settings/domains", {"value": "Example.COM.", "owner": "legal"}).status_code == 303
    with factory() as db:
        assert [t.value for t in repo.list_targets(db, "rdap")] == ["example.com"]
        assert repo.list_targets(db, "tls") == []
    assert "legal" not in admin.get("/settings/probes").text  # kinds do not leak into each other
    assert admin.post("/settings/domains/1/delete").status_code == 303


def test_managed_items_are_read_only(admin, factory):
    with factory() as db:
        repo.sync_source(
            db,
            "inventory",
            [ItemData(name="Managed item", type="license", expiry_date=date(2027, 1, 1), external_id="inv-1")],
        )
        db.commit()
    detail = admin.get("/items/1")
    assert detail.status_code == 200 and "read-only" in detail.text
    assert "/items/1/edit" not in detail.text and "/items/1/delete" not in detail.text
    assert admin.get("/items/1/edit").status_code == 403 and admin.get("/items/1/delete").status_code == 403
    assert admin.post("/items/1", {"name": "hacked", "type": "api_key", "expiry_date": "2030-01-01"}).status_code == 403
    assert admin.post("/items/1/delete").status_code == 403
    with factory() as db:
        assert repo.get_item(db, 1).name == "Managed item"


def test_target_limit(admin, factory):
    with factory() as db:
        for i in range(200):
            repo.create_target(db, "tls", f"h{i}.example.com:443", "", [])
        db.commit()
    r = admin.post("/settings/probes", {"value": "one-more.example.com:443"})
    assert r.status_code == 422 and "limit of 200" in r.text
