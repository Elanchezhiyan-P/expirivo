"""Notifiers: SMTP and a generic JSON webhook (Slack and Teams compatible)."""

from __future__ import annotations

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


class WebhookNotifier:
    kind = c.CHANNEL_WEBHOOK

    def __init__(self, url: str, allow_private: bool) -> None:
        err = validate_webhook_url(url)
        if err:
            raise ValueError(f"webhook: {err}")
        self.url, self.allow_private = url, allow_private

    def send(self, msg: Message) -> None:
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
        payload = {k: v for k, v in payload.items() if v is not None}
        try:
            resp = request("POST", self.url, allow_private=self.allow_private, timeout=15, json_body=payload)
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
