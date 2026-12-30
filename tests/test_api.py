import re

import pytest

from expirivo import repo
from expirivo.security import hash_token

from .webutil import Browser

TOKEN_RE = re.compile(r"exp_[A-Za-z0-9_-]{43}")


@pytest.fixture
def admin(factory):
    b = Browser(factory)
    b.setup_and_login()
    return b


def make_token(b: Browser, name: str, scope: str) -> str:
    r = b.post("/settings/tokens", {"name": name, "scope": scope})
    assert r.status_code == 200, r.text
    m = TOKEN_RE.search(r.text)
    assert m, "token not shown after creation"
    return m.group(0)


def api(b: Browser, method: str, path: str, token: str = "", body: str | None = None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    if body is not None:
        headers["Content-Type"] = "application/json"
    return b.c.request(method, path, headers=headers, content=body)


def test_token_lifecycle_and_hash_only_storage(admin, factory):
    tok = make_token(admin, "ci", "read")
    assert tok not in admin.get("/settings/tokens").text  # shown once
    with factory() as db:
        stored = repo.get_api_token_by_hash(db, hash_token(tok))
        assert stored and stored.token_hash != tok and len(stored.token_hash) == 64
    assert api(admin.new_browser(), "GET", "/api/v1/summary", tok).status_code == 200
    assert admin.post("/settings/tokens/1/delete").status_code == 303
    assert api(admin.new_browser(), "GET", "/api/v1/summary", tok).status_code == 401


def test_token_creation_is_admin_only_and_validated(admin):
    r = admin.post("/settings/tokens", {"name": "", "scope": "root"})
    assert r.status_code == 422 and "Enter a name" in r.text and "Choose a scope" in r.text
    admin.post(
        "/settings/users",
        {
            "username": "bob",
            "first_name": "Bob",
            "email": "bob@gmail.com",
            "role": "user",
            "password": "Correct horse battery 1!",
            "confirm": "Correct horse battery 1!",
        },
    )
    bob = admin.new_browser()
    bob.get("/login")
    bob.post("/login", {"username": "bob", "password": "Correct horse battery 1!"})
    assert bob.get("/settings/tokens").status_code == 403
    assert bob.post("/settings/tokens", {"name": "x", "scope": "write"}).status_code == 403


def test_authentication_and_scopes(admin):
    read, write = make_token(admin, "reader", "read"), make_token(admin, "writer", "write")
    anon = admin.new_browser()
    for token in ("", "exp_nope", "abc123"):
        r = api(anon, "GET", "/api/v1/summary", token)
        assert r.status_code == 401 and r.headers["www-authenticate"] and "error" in r.json(), token
    assert api(admin, "GET", "/api/v1/summary").status_code == 401  # the browser session is not accepted
    body = '{"name":"n","type":"api_key","expires_on":"2027-01-01"}'
    assert api(anon, "PUT", "/api/v1/items/x1", read, body).status_code == 403
    assert api(anon, "DELETE", "/api/v1/items/x1", read).status_code == 403
    assert api(anon, "GET", "/api/v1/summary", write).status_code == 200
    r = api(anon, "GET", "/api/v1/nope", write)
    assert r.status_code == 404 and "unknown endpoint" in r.json()["error"]
    h = api(anon, "GET", "/api/v1/summary", write).headers
    assert (
        h["content-security-policy"]
        and h["cache-control"] == "no-store"
        and h["content-type"].startswith("application/json")
    )


def test_brute_force_is_limited(admin):
    good = make_token(admin, "ok", "read")
    anon = admin.new_browser()
    codes = [api(anon, "GET", "/api/v1/summary", "exp_" + "x" * 43).status_code for _ in range(25)]
    assert codes[-1] == 429
    assert api(anon, "GET", "/api/v1/summary", good).status_code == 429  # a valid token from a locked-out address too


def test_read_endpoints(admin):
    for f in (
        {"name": "cert A", "type": "certificate", "expiry_date": "2026-06-10", "owner": "alice", "tags": "prod"},
        {"name": "domain B", "type": "domain", "expiry_date": "2026-06-20", "owner": "bob"},
        {"name": "key C", "type": "api_key", "expiry_date": "2027-06-20", "owner": "alice"},
    ):
        admin.post("/items", f)
    tok = make_token(admin, "ro", "read")
    anon = admin.new_browser()
    s = api(anon, "GET", "/api/v1/summary", tok).json()
    assert (s["total"], s["expired"], s["due7"], s["healthy"]) == (3, 1, 1, 1)
    lst = api(anon, "GET", "/api/v1/items?owner=alice&sort=-expiry", tok).json()
    assert lst["total"] == 2 and lst["items"][0]["name"] == "key C" and lst["items"][1]["status"] == "expired"
    assert lst["items"][1]["days_left"] == -5 and lst["per_page"] == 50
    assert api(anon, "GET", "/api/v1/items?status=due7", tok).json()["items"][0]["name"] == "domain B"
    p2 = api(anon, "GET", "/api/v1/items?per_page=1&page=2", tok).json()
    assert len(p2["items"]) == 1 and p2["page"] == 2 and p2["total"] == 3
    assert api(anon, "GET", "/api/v1/items?per_page=9999", tok).json()["per_page"] == 100
    one = api(anon, "GET", "/api/v1/items/1", tok).json()
    assert one["name"] == "cert A" and one["expires_on"] == "2026-06-10" and one["tags"] == ["prod"]
    assert one["source"] == "ui" and one["thresholds"] == []
    assert api(anon, "GET", "/api/v1/items/999", tok).status_code == 404
    assert api(anon, "GET", "/api/v1/items/0", tok).status_code == 400


def test_write_endpoints(admin):
    tok = make_token(admin, "rw", "write")
    anon = admin.new_browser()
    body = (
        '{"name":"Payments key","type":"api_key","owner":"ops","tags":["Prod","vault"],'
        '"expires_on":"2027-03-01","thresholds":[10,60]}'
    )
    r = api(anon, "PUT", "/api/v1/items/pay-key", tok, body)
    it = r.json()
    assert r.status_code == 201 and it["source"] == "api" and it["external_id"] == "pay-key"
    assert it["tags"] == ["prod", "vault"] and it["thresholds"] == [60, 10]
    r = api(anon, "PUT", "/api/v1/items/pay-key", tok, body.replace("2027-03-01", "2028-03-01"))
    assert r.status_code == 200 and r.json()["id"] == it["id"] and r.json()["expires_on"] == "2028-03-01"
    # API items are managed by the integration, so the UI treats them as read-only
    assert admin.get(f"/items/{it['id']}/edit").status_code == 403

    bad = {
        '{"name":"","type":"api_key","expires_on":"2027-01-01"}': "name is required",
        '{"name":"n","type":"x","expires_on":"2027-01-01"}': "type must be",
        '{"name":"n","type":"api_key","expires_on":"01/01/2027"}': "expires_on",
        '{"name":"n","type":"api_key","expires_on":"2027-01-01","renewal_link":"javascript:alert(1)"}': "renewal_link",
        '{"name":"n","type":"api_key","expires_on":"2027-01-01","thresholds":[0]}': "thresholds",
    }
    for payload, want in bad.items():
        r = api(anon, "PUT", "/api/v1/items/bad", tok, payload)
        assert r.status_code == 422 and want in r.json()["error"], payload
    assert (
        api(
            anon,
            "PUT",
            "/api/v1/items/bad",
            tok,
            '{"name":"n","type":"api_key","expires_on":"2027-01-01","admin":true}',
        ).status_code
        == 400
    )
    assert api(anon, "PUT", "/api/v1/items/bad", tok, "not json").status_code == 400
    assert api(anon, "PUT", "/api/v1/items/bad", tok, '{"name":"' + "a" * 70000 + '"}').status_code == 400
    assert api(anon, "PUT", "/api/v1/items/bad%20id", tok, body).status_code == 400

    admin.post("/items", {"name": "ui item", "type": "other", "expiry_date": "2027-01-01"})
    assert api(anon, "DELETE", "/api/v1/items/pay-key", tok).status_code == 204
    assert api(anon, "DELETE", "/api/v1/items/pay-key", tok).status_code == 404
    assert api(anon, "GET", f"/api/v1/items/{it['id']}", tok).status_code == 404
    assert api(anon, "DELETE", "/api/v1/items/2", tok).status_code == 404  # the API cannot delete UI items
