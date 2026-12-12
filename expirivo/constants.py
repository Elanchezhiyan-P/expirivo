"""Shared constants and small value types."""

from __future__ import annotations

from datetime import date

DATE_FORMAT = "%Y-%m-%d"

# Item types, in display order.
ITEM_TYPES = [
    "certificate",
    "domain",
    "api_key",
    "client_secret",
    "license",
    "subscription",
    "contract",
    "other",
]
TYPE_LABELS = {
    "certificate": "TLS certificate",
    "domain": "Domain",
    "api_key": "API key",
    "client_secret": "Client secret",
    "license": "Licence",
    "subscription": "Subscription",
    "contract": "Support contract",
    "other": "Other",
}

SOURCE_UI = "ui"
SOURCE_INVENTORY = "inventory"
SOURCE_TLS = "tls-probe"
SOURCE_RDAP = "rdap"
SOURCE_ENTRA = "entra"
SOURCE_API = "api"

ROLE_ADMIN = "admin"
ROLE_USER = "user"
ROLE_VIEWER = "viewer"
ROLES = (ROLE_ADMIN, ROLE_USER, ROLE_VIEWER)

CHANNEL_SMTP = "smtp"
CHANNEL_WEBHOOK = "webhook"

TARGET_TLS = "tls"
TARGET_RDAP = "rdap"

ALERT_SENT = "sent"
ALERT_FAILED = "failed"

SCOPE_READ = "read"
SCOPE_WRITE = "write"

DEFAULT_THRESHOLDS = [30, 14, 7, 1]
EXPIRED_THRESHOLD = 0


def type_label(t: str) -> str:
    return TYPE_LABELS.get(t, t)


def valid_type(t: str) -> bool:
    return t in TYPE_LABELS


class ThresholdError(ValueError):
    """An invalid alert threshold list."""


def parse_thresholds(text: str) -> list[int]:
    """Parse "30, 14,7" into a descending list of unique days (1..365)."""
    out: set[int] = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            n = int(part)
        except ValueError:
            n = 0
        if not 1 <= n <= 365:
            raise ThresholdError(f"invalid threshold {part!r}: use whole days between 1 and 365")
        out.add(n)
    return sorted(out, reverse=True)


def format_thresholds(values: list[int]) -> str:
    return ",".join(str(v) for v in values)


def today_in(now, zone) -> date:  # noqa: ANN001 - datetime and tzinfo
    """The calendar date of ``now`` in ``zone``."""
    return now.astimezone(zone).date()
