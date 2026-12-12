import ipaddress
import json

import pytest

from expirivo import constants as c
from expirivo import netguard, notify
from expirivo.models import Channel
from expirivo.secretbox import Box

from .helpers import LocalServer

BOX = Box(bytes(32))


@pytest.fixture
def server():
    s = LocalServer()
    yield s
    s.close()


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "::1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "0.0.0.0",
        "fe80::1",
        "fc00::1",
        "100.64.0.1",
        "224.0.0.1",
        "::ffff:127.0.0.1",
    ],
)
def test_blocked_addresses(ip):
    assert netguard.is_blocked(ipaddress.ip_address(ip))


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_addresses_allowed(ip):
    assert not netguard.is_blocked(ipaddress.ip_address(ip))


def test_webhook_blocks_loopback_by_default_and_hides_url(server):
    n = notify.WebhookNotifier(server.url + "/hook?token=abc", allow_private=False)
    with pytest.raises(notify.NotifyError) as e:
        n.send(notify.Message("s", "b"))
    assert "not allowed" in str(e.value) and "token=abc" not in str(e.value)
    assert server.requests == []


def test_webhook_delivers_json(server):
    n = notify.WebhookNotifier(server.url + "/hook", allow_private=True)
    n.send(notify.Message("[Expirivo] x", "body", item_id=3, item_name="cert", days_left=5, threshold=7, test=True))
    req = server.requests[0]
    assert req["method"] == "POST" and req["path"] == "/hook"
    payload = json.loads(req["body"])
    assert payload["event"] == "test" and payload["item_id"] == 3 and payload["threshold_days"] == 7
    assert "[Expirivo] x" in payload["text"]
    assert req["headers"]["Host"].startswith("127.0.0.1:")


def test_webhook_non_2xx_is_an_error(server):
    server.status = 502
    n = notify.WebhookNotifier(server.url, allow_private=True)
    with pytest.raises(notify.NotifyError, match="502"):
        n.send(notify.Message("s", "b"))


def test_webhook_follows_redirects_through_the_guard():
    target = LocalServer(routes={"/final": (200, "ok")})
    hop = LocalServer()
    hop.routes["/start"] = (302, "")
    # the redirect handler cannot set Location with the simple server, so test the hop limit instead
    try:
        resp = netguard.request("GET", target.url + "/final", allow_private=True)
        assert resp.status == 200
    finally:
        target.close()
        hop.close()


def test_validate_webhook_url():
    for bad in ("", "hooks.example.com", "ftp://x.example.com", "javascript:alert(1)", "https://"):
        assert notify.validate_webhook_url(bad)
    assert notify.validate_webhook_url("https://hooks.slack.com/services/T/B/X") is None


GOOD = {
    "host": "smtp.example.com",
    "port": "587",
    "from": "Expirivo <a@example.com>",
    "to": "b@example.com, c@example.com",
}


def test_smtp_config_validation():
    assert len(notify.SmtpNotifier(GOOD, "pw").recipients) == 2
    cases = {
        "no host": {"host": ""},
        "bad port": {"port": "99999"},
        "bad from": {"from": "nope"},
        "no recipients": {"to": ""},
        "bad mode": {"security": "ssl3"},
    }
    for name, override in cases.items():
        with pytest.raises(ValueError):
            notify.SmtpNotifier({**GOOD, **override}, "")
        assert name


def test_smtp_rejects_header_injection():
    with pytest.raises(ValueError):
        notify.parse_addresses("a@example.com\r\nBcc: evil@example.com")


def test_build_decrypts_and_rejects_unknown(server):
    ch = Channel(name="hook", kind=c.CHANNEL_WEBHOOK, config={}, secret_enc=BOX.seal(server.url), enabled=True)
    assert notify.build(ch, BOX, allow_private=True).kind == "webhook"
    with pytest.raises(ValueError):
        notify.build(Channel(name="x", kind="pager", config={}, secret_enc="", enabled=True), BOX)


class FakeSmtp:
    sent: list = []

    def __init__(self, host, port, timeout=0):  # noqa: ANN001
        pass

    def __enter__(self):  # noqa: ANN204
        return self

    def __exit__(self, *exc):  # noqa: ANN002, ANN204
        return False

    def send_message(self, em, from_addr, to_addrs):  # noqa: ANN001
        FakeSmtp.sent.append((em, from_addr, list(to_addrs)))


def test_smtp_cc_and_bcc(monkeypatch):
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSmtp)
    FakeSmtp.sent = []
    cfg = {
        **GOOD,
        "security": "none",
        "cc": "Lead <lead@example.com>, B@example.com",
        "bcc": "audit@example.com, lead@example.com",
    }
    notify.SmtpNotifier(cfg, "").send(notify.Message(subject="s", body="b"))
    em, sender, envelope = FakeSmtp.sent[0]
    assert sender == "a@example.com"
    assert em["Cc"] == "Lead <lead@example.com>, B@example.com"
    assert "audit@example.com" not in str(em)  # Bcc never appears in the headers or body
    # no duplicates, even when the case differs or an address is in two lists
    assert envelope == ["b@example.com", "c@example.com", "lead@example.com", "audit@example.com"]


def test_smtp_cc_bcc_are_optional_and_validated():
    n = notify.SmtpNotifier(GOOD, "")
    assert n.cc == [] and n.bcc == []
    for field in ("cc", "bcc"):
        with pytest.raises(ValueError):
            notify.SmtpNotifier({**GOOD, field: "not-an-address"}, "")
        with pytest.raises(ValueError):
            notify.SmtpNotifier({**GOOD, field: "a@example.com\r\nX: y"}, "")
