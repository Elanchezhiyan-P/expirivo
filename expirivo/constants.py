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
    "ssh_key",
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
    "ssh_key": "SSH key",
    "license": "Licence",
    "subscription": "Subscription",
    "contract": "Support contract",
    "other": "Other",
}

ENVIRONMENTS = ["Production", "Staging", "Development", "Other"]
YES_NO = ["Yes", "No"]


def _f(key: str, label: str, placeholder: str = "", options: list[str] | None = None, hint: str = "") -> dict:
    return {"key": key, "label": label, "placeholder": placeholder, "options": options or [], "hint": hint}


LOCATIONS = ["Self-hosted server", "Kubernetes", "AWS", "Azure", "Google Cloud", "Other"]


# What each type needs to know besides name, date and owner. Never a secret value.
TYPE_FIELDS: dict[str, list[dict]] = {
    "certificate": [
        _f("host", "Host or domain", "api.example.com"),
        _f("issuer", "Issuer (CA)", "Let's Encrypt, DigiCert..."),
        _f("auto_renew", "Renews automatically", options=YES_NO),
    ],
    "domain": [
        _f("registrar", "Registrar", "GoDaddy, Namecheap, Route 53..."),
        _f("auto_renew", "Renews automatically", options=YES_NO),
    ],
    "api_key": [
        _f("service", "Service or provider", "Stripe, GitHub, AWS..."),
        _f("used_by", "Where it is used", "Billing service, CI pipeline...", hint="Describe it. Never paste the key."),
    ],
    "client_secret": [
        _f("app", "App or client ID", "Billing app"),
        _f("tenant", "Tenant or directory", "contoso.onmicrosoft.com"),
    ],
    "ssh_key": [
        _f("server", "Server or account", "deploy@build-01"),
        _f("used_by", "Where it is used", "Deploy job", hint="Describe it. Never paste the key."),
    ],
    "license": [
        _f("vendor", "Vendor", "Datadog, JetBrains..."),
        _f("seats", "Seats or quantity", "25"),
        _f("license_ref", "Order or licence reference", "PO-1042", hint="A reference, not the licence key."),
    ],
    "subscription": [
        _f("vendor", "Vendor", "Slack, Figma..."),
        _f("plan", "Plan or account", "Business, team-42"),
        _f("billing", "Billing cycle", options=["Monthly", "Quarterly", "Yearly"]),
        _f("auto_renew", "Renews automatically", options=YES_NO),
    ],
    "contract": [
        _f("vendor", "Vendor", "Dell, Microsoft..."),
        _f("contract_no", "Contract or PO number", "C-2026-117"),
        _f("contact", "Vendor contact", "Name or email"),
    ],
    "other": [],
}
# Asked for every type, so anything can be told apart by where it runs.
COMMON_FIELDS: list[dict] = [
    _f("environment", "Environment", options=ENVIRONMENTS),
    _f("location", "Where it lives", options=LOCATIONS),
]
NAME_HINTS = {
    "certificate": "api.example.com",
    "domain": "example.com",
    "api_key": "Stripe live API key",
    "client_secret": "Entra client secret: billing",
    "ssh_key": "deploy@build-01 key",
    "license": "Datadog licence",
    "subscription": "Slack Business+",
    "contract": "Dell ProSupport",
    "other": "What are you tracking?",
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

SETTING_FEED_TOKEN = "feed_token"  # sealed with the master key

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
