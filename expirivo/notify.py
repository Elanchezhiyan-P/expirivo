"""Notifiers: SMTP and a generic JSON webhook (Slack and Teams compatible)."""

from __future__ import annotations

import copy
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, getaddresses, parseaddr
from typing import Protocol
from urllib.parse import urlsplit

from . import constants as c
from .models import Channel
from .netguard import BlockedAddressError, request
from .secretbox import Box

SMTP_STARTTLS, SMTP_TLS, SMTP_NONE = "starttls", "tls", "none"


@dataclass
class Message:
    subject: str
    body: str
    item_id: int = 0
    item_name: str = ""
    item_type: str = ""
    owner: str = ""
    expiry_date: str = ""
    days_left: int = 0
    threshold: int = 0
    expired: bool = False
    link: str = ""
    test: bool = False
    event: str = ""

    @property
    def renew_link(self) -> str:
        return f"{self.link}/renew" if self.link and self.item_id else ""


class Notifier(Protocol):
    kind: str

    def send(self, msg: Message) -> None: ...


class NotifyError(Exception):
    """A delivery failure with a message that is safe to show (never includes secrets)."""


def parse_addresses(text: str, *, allow_empty: bool = False) -> list[tuple[str, str]]:
    """Parse a comma separated recipient list into (name, address) pairs."""
    if "\r" in text or "\n" in text:
        raise ValueError("addresses must not contain line breaks")
    out = []
    for name, addr in getaddresses([text]):
        if not addr:
            continue
        if "@" not in addr or any(ch in addr for ch in " \r\n<>"):
            raise ValueError(f"invalid address {addr!r}")
        out.append((name, addr))
    if not out and not allow_empty:
        raise ValueError("at least one recipient is required")
    return out


def validate_webhook_url(url: str) -> str | None:
    """Return an error message, or None when the URL is acceptable."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "URL must start with https:// or http:// and include a host"
    return None


class SmtpNotifier:
    kind = c.CHANNEL_SMTP

    def __init__(self, config: dict, password: str) -> None:
        self.host = (config.get("host") or "").strip()
        self.port = str(config.get("port") or "")
        self.username = (config.get("username") or "").strip()
        self.security = config.get("security") or SMTP_STARTTLS
        self.password = password
        if not self.host:
            raise ValueError("smtp: host is required")
        if not self.port.isdigit() or not 1 <= int(self.port) <= 65535:
            raise ValueError("smtp: port must be 1-65535")
        if self.security not in (SMTP_STARTTLS, SMTP_TLS, SMTP_NONE):
            raise ValueError("smtp: security must be starttls, tls or none")
        name, addr = parseaddr(config.get("from") or "")
        if "@" not in addr:
            raise ValueError("smtp: invalid from address")
        self.sender = (name, addr)
        self.recipients = parse_addresses(config.get("to") or "")
        self.cc = parse_addresses(config.get("cc") or "", allow_empty=True)
        self.bcc = parse_addresses(config.get("bcc") or "", allow_empty=True)

    def for_recipient(self, address: str) -> SmtpNotifier:
        """The same server and sender, but the message goes only to one address (an item's owner)."""
        other = copy.copy(self)
        other.recipients, other.cc, other.bcc = [("", address)], [], []
        return other

    def envelope_recipients(self) -> list[str]:
        """To, Cc and Bcc addresses without duplicates (compared case-insensitively), in that order."""
        seen: set[str] = set()
        out: list[str] = []
        for _, addr in [*self.recipients, *self.cc, *self.bcc]:
            if addr.lower() not in seen:
                seen.add(addr.lower())
                out.append(addr)
        return out

    def send(self, msg: Message) -> None:
        em = EmailMessage()  # rejects CR/LF in headers, so header injection is not possible
        em["From"] = f"{self.sender[0]} <{self.sender[1]}>" if self.sender[0] else self.sender[1]
        em["To"] = ", ".join(f"{n} <{a}>" if n else a for n, a in self.recipients)
        if self.cc:
            em["Cc"] = ", ".join(f"{n} <{a}>" if n else a for n, a in self.cc)
        # Bcc addresses go in the envelope only, never in a header, so other recipients cannot see them
        em["Subject"] = msg.subject.replace("\r", " ").replace("\n", " ")
        em["Date"] = formatdate(usegmt=True)
        em.set_content(msg.body)
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            if self.security == SMTP_TLS:
                server: smtplib.SMTP = smtplib.SMTP_SSL(self.host, int(self.port), timeout=30, context=context)
            else:
                server = smtplib.SMTP(self.host, int(self.port), timeout=30)
            with server:
                if self.security == SMTP_STARTTLS:
                    server.ehlo()
                    if not server.has_extn("starttls"):
                        raise NotifyError(
                            "server does not offer STARTTLS; choose security 'none' only on trusted networks"
                        )
                    server.starttls(context=context)
                    server.ehlo()
                if self.username:
                    if self.security == SMTP_NONE:
                        raise NotifyError("refusing to send credentials without TLS")
                    server.login(self.username, self.password)
                server.send_message(em, from_addr=self.sender[1], to_addrs=self.envelope_recipients())
        except NotifyError:
            raise
        except (OSError, smtplib.SMTPException) as e:
            raise NotifyError(f"smtp: {type(e).__name__}: {e}") from e


_SLACK_HOSTS = ("hooks.slack.com", ".slack.com")
_TEAMS_HOSTS = (".webhook.office.com", "webhook.office.com", ".logic.azure.com", ".powerplatform.com", ".office.com")


def webhook_flavor(url: str) -> str:
    """``slack``, ``teams`` or ``generic``, guessed from the host of the webhook URL."""
    host = (urlsplit(url).hostname or "").lower()
    if host == "hooks.slack.com" or host.endswith(".slack.com"):
        return "slack"
    if host.endswith(_TEAMS_HOSTS) or host == "webhook.office.com":
        return "teams"
    return "generic"


def _when(msg: Message) -> str:
    if msg.expired:
        return f"expired {-msg.days_left} day(s) ago"
    return "expires today" if msg.days_left == 0 else f"expires in {msg.days_left} day(s)"


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_payload(msg: Message) -> dict:
    """Block Kit message: a header, the key facts and Open and Renew buttons."""
    blocks: list[dict] = [{"type": "header", "text": {"type": "plain_text", "text": msg.subject[:150]}}]
    if msg.item_id:
        facts = [
            ("Type", c.type_label(msg.item_type)),
            ("Owner", msg.owner or "-"),
            ("Expires", msg.expiry_date),
            ("When", _when(msg)),
        ]
        blocks.append(
            {
                "type": "section",
                "fields": [{"type": "mrkdwn", "text": f"*{k}*\n{_slack_escape(v)}"} for k, v in facts],
            }
        )
    else:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": _slack_escape(msg.body)[:2900]}})
    buttons = []
    if msg.link:
        buttons.append({"type": "button", "text": {"type": "plain_text", "text": "Open"}, "url": msg.link})
    if msg.renew_link:
        buttons.append(
            {
                "type": "button",
                "style": "primary",
                "text": {"type": "plain_text", "text": "Renew"},
                "url": msg.renew_link,
            }
        )
    if buttons:
        blocks.append({"type": "actions", "elements": buttons})
    return {"text": msg.subject, "blocks": blocks}


def teams_payload(msg: Message) -> dict:
    """An Adaptive Card in the envelope that Teams webhooks and Workflows accept."""
    color = "Attention" if msg.expired else "Warning" if msg.item_id else "Default"
    body: list[dict] = [
        {"type": "TextBlock", "text": msg.subject, "weight": "Bolder", "size": "Medium", "wrap": True, "color": color}
    ]
    if msg.item_id:
        facts = [
            ("Type", c.type_label(msg.item_type)),
            ("Owner", msg.owner or "-"),
            ("Expires", msg.expiry_date),
            ("When", _when(msg)),
        ]
        body.append({"type": "FactSet", "facts": [{"title": k, "value": v} for k, v in facts]})
    else:
        body.append({"type": "TextBlock", "text": msg.body, "wrap": True})
    actions = []
    if msg.link:
        actions.append({"type": "Action.OpenUrl", "title": "Open", "url": msg.link})
    if msg.renew_link:
        actions.append({"type": "Action.OpenUrl", "title": "Renew", "url": msg.renew_link})
    card = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": body,
    }
    if actions:
        card["actions"] = actions
    return {
        "type": "message",
        "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}
        ],
    }


class WebhookNotifier:
    kind = c.CHANNEL_WEBHOOK

    def __init__(self, url: str, allow_private: bool) -> None:
        err = validate_webhook_url(url)
        if err:
            raise ValueError(f"webhook: {err}")
        self.url, self.allow_private = url, allow_private

    def payload(self, msg: Message) -> dict:
        flavor = webhook_flavor(self.url)
        if flavor == "slack":
            return slack_payload(msg)
        if flavor == "teams":
            return teams_payload(msg)
        payload = {
            "text": f"{msg.subject}\n{msg.body}",
            "event": msg.event or ("test" if msg.test else "expiry_alert"),
            "item_id": msg.item_id or None,
            "name": msg.item_name or None,
            "type": msg.item_type or None,
            "owner": msg.owner or None,
            "expiry_date": msg.expiry_date or None,
            "days_left": msg.days_left,
            "threshold_days": msg.threshold,
            "expired": msg.expired,
            "url": msg.link or None,
        }
        return {k: v for k, v in payload.items() if v is not None}

    def send(self, msg: Message) -> None:
        try:
            resp = request("POST", self.url, allow_private=self.allow_private, timeout=15, json_body=self.payload(msg))
        except BlockedAddressError as e:
            raise NotifyError(str(e)) from e
        except (OSError, ValueError) as e:
            # Never echo the URL: it is a secret.
            raise NotifyError(f"webhook request failed: {type(e).__name__}") from e
        if not 200 <= resp.status <= 299:
            raise NotifyError(f"webhook returned HTTP {resp.status}")


def build(channel: Channel, box: Box, *, allow_private: bool = False) -> Notifier:
    """Create a notifier from a stored channel, decrypting its secret."""
    secret = box.open(channel.secret_enc) if channel.secret_enc else ""
    if channel.kind == c.CHANNEL_SMTP:
        return SmtpNotifier(channel.config or {}, secret)
    if channel.kind == c.CHANNEL_WEBHOOK:
        return WebhookNotifier(secret, allow_private)
    raise ValueError(f"channel {channel.name!r}: unknown kind {channel.kind!r}")
