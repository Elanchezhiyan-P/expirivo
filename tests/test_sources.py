import datetime as dt
from datetime import UTC, date, datetime

import pytest

from expirivo import constants as c
from expirivo import repo
from expirivo.sources.entra import EntraError, EntraSource
from expirivo.sources.inventory import InventoryError, InventorySource
from expirivo.sources.inventory import parse as parse_inventory
from expirivo.sources.rdap import RdapSource, validate_domain
from expirivo.sources.tlsprobe import TlsProbeSource, probe, validate_target

from .helpers import LocalServer, tls_server

# --------------------------------------------------------------- inventory

VALID = """
items:
  - id: payments-cert
    name: Payments API certificate
    type: certificate
    owner: alice
    tags: [prod, Payments]
    expires: 2027-03-01
    renewal_link: https://example.com/renew
    thresholds: [30, 60]
  - id: vendor-support
    name: Vendor support contract
    type: contract
    expires: "2027-06-30"
"""


def test_inventory_parses_valid_file():
    items = parse_inventory(VALID)
    assert len(items) == 2
    a = items[0]
    assert (a.external_id, a.type, a.owner, a.expiry_date) == (
        "payments-cert",
        "certificate",
        "alice",
        date(2027, 3, 1),
    )
    assert a.thresholds == [60, 30]
    assert items[1].expiry_date == date(2027, 6, 30)  # quoted dates work too


def test_inventory_reports_every_problem():
    with pytest.raises(InventoryError) as e:
        parse_inventory("""
items:
  - {id: a, name: ok, type: api_key, expires: 2027-01-01}
  - {id: a, name: duplicate, type: api_key, expires: 2027-01-01}
  - {id: "bad id!", name: "", type: nonsense, expires: 01/02/2027, renewal_link: "javascript:alert(1)", thresholds: [0]}
""")
    msg = str(e.value)
    for want in (
        "duplicate id",
        "id is required",
        "name is required",
        "type must be",
        "expires must be",
        "renewal_link",
        "thresholds",
    ):
        assert want in msg, want


def test_inventory_rejects_broken_yaml_and_missing_file(tmp_path):
    with pytest.raises(InventoryError):
        parse_inventory("items: [unterminated")
    with pytest.raises(InventoryError):
        InventorySource(str(tmp_path / "missing.yaml")).discover()


def test_inventory_source_reads_file(tmp_path):
    f = tmp_path / "inv.yaml"
    f.write_text(VALID, encoding="utf-8")
    assert len(InventorySource(str(f)).discover().items) == 2


# ---------------------------------------------------------------- tls probe


def test_probe_reads_not_after():
    addr, sock = tls_server(dt.datetime(2027, 5, 17, 13, 45))
    try:
        assert probe(addr, allow_private=True) == date(2027, 5, 17)
    finally:
        sock.close()


def test_probe_blocks_private_by_default():
    addr, sock = tls_server(dt.datetime(2027, 1, 1))
    try:
        with pytest.raises(OSError, match="not allowed"):
            probe(addr, allow_private=False)
    finally:
        sock.close()


def test_probe_errors():
    with pytest.raises(OSError):
        probe("127.0.0.1:1", allow_private=True)  # nothing listens


@pytest.mark.parametrize("good", ["example.com:443", "10.0.0.1:8443", "[::1]:443"])
def test_validate_target_accepts(good):
    assert validate_target(good) is None


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "example.com",
        "example.com:0",
        "example.com:99999",
        "https://example.com:443",
        "a b:443",
        "x/y:443",
        ":443",
        "example.com:0443",
    ],
)
def test_validate_target_rejects(bad):
    assert validate_target(bad)


def test_tls_discover_keeps_failed_targets(factory):
    good, sock = tls_server(dt.datetime(2027, 1, 2, 3, 4, 5))
    try:
        with factory() as db:
            for v in (good, "127.0.0.1:1"):
                repo.create_target(db, c.TARGET_TLS, v, "o", [])
            db.commit()
        src = TlsProbeSource(factory, allow_private=True)
        res = src.discover()
        assert [i.external_id for i in res.items] == [good] and res.items[0].type == "certificate"
        assert res.keep == ["127.0.0.1:1"]
        with factory() as db:
            results = {t.value: t.last_error for t in repo.list_targets(db, c.TARGET_TLS)}
        assert results[good] == "" and results["127.0.0.1:1"]
        assert src.min_interval == 3600 and src.name == "tls-probe"
    finally:
        sock.close()


# --------------------------------------------------------------------- rdap


@pytest.fixture
def rdap_server():
    s = LocalServer()

    def handler(req):
        path = req["path"]
        if path == "/dns.json":
            return 200, {"services": [[["com", "net"], [s.url + "/rdap/"]], [["org"], [s.url + "/rdap/"]]]}, {}
        if path == "/rdap/domain/example.com":
            return (
                200,
                {
                    "events": [
                        {"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"},
                        {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
                    ]
                },
                {},
            )
        if path == "/rdap/domain/noexpiry.org":
            return 200, {"events": [{"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"}]}, {}
        if path == "/rdap/domain/limited.org":
            return 429, "", {}
        return 404, "", {}

    s.handler = handler
    yield s
    s.close()


def test_rdap_lookup_and_bootstrap_cache(factory, rdap_server):
    src = RdapSource(factory, allow_private=True, bootstrap_url=rdap_server.url + "/dns.json")
    assert src.lookup("example.com") == date(2027, 8, 13)
    with pytest.raises(OSError):
        src.lookup("again.com")
    assert sum(1 for r in rdap_server.requests if r["path"] == "/dns.json") == 1  # cached
    for domain, want in {
        "nope.xyz": "no RDAP service",
        "noexpiry.org": "does not publish",
        "limited.org": "rate limited",
    }.items():
        with pytest.raises(OSError, match=want):
            src.lookup(domain)
    with pytest.raises(ValueError, match="enter a domain name"):
        src.lookup("bad_name.com")


def test_rdap_discover_keeps_failures(factory, rdap_server):
    with factory() as db:
        for d in ("example.com", "limited.org"):
            repo.create_target(db, c.TARGET_RDAP, d, "ops", [])
        db.commit()
    res = RdapSource(factory, allow_private=True, bootstrap_url=rdap_server.url + "/dns.json").discover()
    assert [i.external_id for i in res.items] == ["example.com"] and res.items[0].type == "domain"
    assert res.keep == ["limited.org"]


def test_rdap_blocked_by_default(factory, rdap_server):
    src = RdapSource(factory, allow_private=False, bootstrap_url=rdap_server.url + "/dns.json")
    with pytest.raises(OSError, match="not allowed"):
        src.lookup("example.com")


def test_validate_domain():
    assert validate_domain("example.com") is None
    for bad in ("", "example", "ex ample.com", "https://example.com", "-bad.com", "a" * 300 + ".com"):
        assert validate_domain(bad)


# -------------------------------------------------------------------- entra

NOW = datetime(2026, 6, 15, 10, 0, tzinfo=UTC)


def _app(id_, app_id, name, pw=None, certs=None, owner=""):
    a = {
        "id": id_,
        "appId": app_id,
        "displayName": name,
        "passwordCredentials": pw or [],
        "keyCredentials": certs or [],
    }
    if owner:
        a["owners"] = [{"userPrincipalName": owner}]
    return a


def _cred(key, name, end):
    return {"keyId": key, "displayName": name, "endDateTime": end, "hint": "SEC"}  # hint must never be used


@pytest.fixture
def graph():
    s = LocalServer()
    state = {"token_status": 200, "graph_status": 200, "throttle": 0, "bad_next": False, "token_form": None}

    def handler(req):
        path = req["path"].split("?")[0]
        if path == "/contoso.onmicrosoft.com/oauth2/v2.0/token":
            state["token_form"] = req["body"]
            if state["token_status"] != 200:
                return (
                    state["token_status"],
                    {
                        "error": "invalid_client",
                        "error_description": "AADSTS7000215: Invalid client secret.\r\nTrace ID: abc",
                    },
                    {},
                )
            return 200, {"access_token": "tok-123", "token_type": "Bearer"}, {}
        if path == "/v1.0/applications":
            state["auth"] = req["headers"].get("Authorization")
            if state["throttle"] > 0:
                state["throttle"] -= 1
                return 429, "", {"Retry-After": "0"}
            if state["graph_status"] != 200:
                return state["graph_status"], "", {}
            if "page=2" in req["path"]:
                return (
                    200,
                    {
                        "value": [
                            _app(
                                "obj-2", "app-2", "Billing", certs=[_cred("cccccccc-3333", "", "2026-12-31T23:59:59Z")]
                            )
                        ]
                    },
                    {},
                )
            nxt = "https://evil.example/steal" if state["bad_next"] else s.url + "/v1.0/applications?page=2"
            return (
                200,
                {
                    "@odata.nextLink": nxt,
                    "value": [
                        _app(
                            "obj-1",
                            "app-1",
                            "Payments",
                            pw=[
                                _cred("aaaaaaaa-1111", "prod secret", "2026-07-01T08:30:00Z"),
                                _cred("bbbbbbbb-2222", "old leftover", "2026-05-01T00:00:00Z"),  # expired six weeks ago
                                _cred(
                                    "dddddddd-4444", "just expired", "2026-06-12T00:00:00Z"
                                ),  # expired three days ago
                            ],
                            owner="alice@contoso.com",
                        )
                    ],
                },
                {},
            )
        return 404, "", {}

    s.handler = handler
    s.state = state
    yield s
    s.close()


def entra(graph) -> EntraSource:
    return EntraSource(
        "contoso.onmicrosoft.com",
        "client-1",
        "s3cret",
        auth_base=graph.url,
        graph_base=graph.url,
        now=lambda: NOW,
        sleep=lambda _s: None,
    )


def test_entra_maps_credentials(graph):
    res = entra(graph).discover()
    assert len(res.items) == 3  # the six-week-old leftover is skipped
    by = {i.external_id: i for i in res.items}
    s = by["entra:obj-1:aaaaaaaa-1111"]
    assert (s.type, s.owner, s.name, s.expiry_date, s.tags) == (
        "client_secret",
        "alice@contoso.com",
        'Payments - client secret "prod secret"',
        date(2026, 7, 1),
        ["entra"],
    )
    assert s.renewal_link.startswith("https://portal.azure.com/") and "app-1" in s.renewal_link
    cert = by["entra:obj-2:cccccccc-3333"]
    assert (cert.type, cert.name, cert.owner) == ("certificate", "Billing - certificate (key cccccccc)", "")
    assert "entra:obj-1:dddddddd-4444" in by  # inside the grace window: still gets its expired alert
    assert all("SEC" not in i.name + i.notes for i in res.items)  # the credential hint is never used


def test_entra_request_shape(graph):
    entra(graph).discover()
    assert (
        "grant_type=client_credentials" in graph.state["token_form"]
        and "client_id=client-1" in graph.state["token_form"]
    )
    assert graph.state["auth"] == "Bearer tok-123"


def test_entra_errors_are_actionable(graph):
    graph.state["token_status"] = 401
    with pytest.raises(EntraError) as e:
        entra(graph).discover()
    assert "invalid_client" in str(e.value) and "Trace ID" not in str(e.value) and "s3cret" not in str(e.value)
    graph.state["token_status"], graph.state["graph_status"] = 200, 403
    with pytest.raises(EntraError, match=r"Application\.Read\.All"):
        entra(graph).discover()
    graph.state["graph_status"] = 500
    with pytest.raises(EntraError, match="HTTP 500"):
        entra(graph).discover()


def test_entra_retries_throttling(graph):
    graph.state["throttle"] = 2
    assert len(entra(graph).discover().items) == 3
    graph.state["throttle"] = 10
    with pytest.raises(EntraError):
        entra(graph).discover()


def test_entra_refuses_foreign_next_link(graph):
    graph.state["bad_next"] = True
    with pytest.raises(EntraError, match="refusing to follow"):
        entra(graph).discover()


def test_entra_validation():
    ok = EntraSource("72f988bf-86f1-41af-91ab-2d7cd011db47", "c", "s")
    ok.validate()
    for tenant, cid, secret in (("x/../y", "c", "s"), ("", "c", "s"), ("t", "", "s"), ("t", "c", "")):
        with pytest.raises(ValueError):
            EntraSource(tenant, cid, secret).validate()
    assert ok.name == "entra" and ok.min_interval == 3600
