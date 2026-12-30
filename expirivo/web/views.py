"""View models and form parsing shared by the web routers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime
from email.utils import parseaddr
from urllib.parse import urlsplit

from .. import constants as c
from ..engine import STATUSES, Status, days_until, status_for_days
from ..models import Item
from ..repo import ItemData, normalize_tags

RUNWAY_DAYS = 90
PAGE_SIZE = 20

EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s.]{2,}")
# Company domains are welcome; throwaway mailbox services (and their subdomains) are not.
DISPOSABLE_EMAIL_DOMAINS = frozenset(
    """10minutemail.com dispostable.com emailondeck.com fakeinbox.com getairmail.com getnada.com grr.la
    guerrillamail.com guerrillamail.net maildrop.cc mailinator.com mailnesia.com mintemail.com moakt.com
    mohmal.com mytemp.email sharklasers.com spamgourmet.com temp-mail.org tempmail.com tempmailo.com
    throwawaymail.com trashmail.com yopmail.com""".split()  # noqa: SIM905 - easier to extend as text
)
DISPOSABLE_MESSAGE = "Temporary email addresses are not accepted. Use your work or personal address."


def is_disposable(domain: str) -> bool:
    labels = domain.lower().split(".")
    return any(".".join(labels[i:]) in DISPOSABLE_EMAIL_DOMAINS for i in range(len(labels) - 1))


def username_base(email: str) -> str:
    """The internal account name for an email: its local part, limited to the characters a username allows."""
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", email.split("@", 1)[0]).strip("-.")[:60]
    return base if len(base) >= 3 else f"user-{base}"


def email_error(email: str) -> str:
    """Why an account email is not acceptable, or an empty string."""
    if len(email) > 254 or not EMAIL_RE.fullmatch(email):
        return "Enter a valid email address."
    if is_disposable(email.rsplit("@", 1)[1]):
        return DISPOSABLE_MESSAGE
    return ""


def days_text(d: int) -> str:
    if d < -1:
        return f"{-d} days ago"
    if d == -1:
        return "yesterday"
    if d == 0:
        return "today"
    if d == 1:
        return "tomorrow"
    return f"in {d} days"


def runway_pct(days: int) -> float:
    if days <= 0:
        return 0.0
    return 100.0 if days >= RUNWAY_DAYS else days * 100 / RUNWAY_DAYS


@dataclass
class ItemView:
    """An item with its evaluated status; unknown attributes fall through to the item."""

    item: Item
    status: Status
    days: int
    days_text: str
    runway_pct: float
    days_abs: int

    def __getattr__(self, name: str):  # noqa: ANN204
        return getattr(self.item, name)


def view_item(item: Item, today: date) -> ItemView:
    d = days_until(item.expiry_date, today)
    return ItemView(item, status_for_days(d), d, days_text(d), runway_pct(d), abs(d))


def view_items(items: list[Item], today: date) -> list[ItemView]:
    return [view_item(i, today) for i in items]


@dataclass
class Segment:
    status: Status
    x: float
    w: float


def segments(counts: dict[Status, int], total: int) -> list[Segment]:
    if not total:
        return []
    out, x = [], 0.0
    for st in STATUSES:
        n = counts.get(st, 0)
        if n:
            w = n * 100 / total
            out.append(Segment(st, x, w))
            x += w
    return out


# ---------------------------------------------------------------- item form


_COST_RE = re.compile(r"^\d{1,10}(\.\d{1,2})?$")
CURRENCY_RE = re.compile(r"^[A-Z]{3}$")


def cost_input(minor: int) -> str:
    """The cost as typed into a form: ``1200`` or ``1200.50``; empty when no cost is set."""
    if not minor:
        return ""
    major, cents = divmod(minor, 100)
    return f"{major}.{cents:02d}" if cents else str(major)


_HAS_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_HOST_PORT = re.compile(r"^[A-Za-z0-9.-]+:\d{1,5}(/|$)")


def add_scheme(link: str) -> str:
    """Let people paste ``example.com/renew``: add https:// only when there is no scheme at all.

    Anything else that carries a scheme, such as ``javascript:...``, is left alone so validation rejects it.
    """
    if not link or " " in link:
        return link
    if _HAS_SCHEME.match(link) and not _HOST_PORT.match(link):
        return link
    return "https://" + link


@dataclass
class ItemForm:
    name: str = ""
    type: str = "certificate"
    owner: str = ""
    tags: str = ""
    expiry_date: str = ""
    notes: str = ""
    renewal_link: str = ""
    thresholds: str = ""
    owner_email: str = ""
    cost: str = ""
    currency: str = ""
    attrs: dict[str, str] = field(default_factory=dict)
    id: int = 0
    editing: bool = False
    errors: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_item(cls, item: Item) -> ItemForm:
        return cls(
            name=item.name,
            type=item.type,
            owner=item.owner,
            tags=", ".join(item.tags),
            expiry_date=item.expiry_date.isoformat(),
            notes=item.notes,
            renewal_link=item.renewal_link,
            thresholds=item.thresholds,
            owner_email=item.owner_email,
            cost=cost_input(item.cost_minor),
            currency=item.currency,
            attrs=dict(item.attrs or {}),
            id=item.id,
            editing=True,
        )

    def validate(self) -> ItemData | None:
        """Validate the submitted fields; fill ``errors`` and return the data when valid."""
        self.errors = {}
        self.name, self.owner = self.name.strip(), self.owner.strip()
        self.expiry_date, self.notes = self.expiry_date.strip(), self.notes.strip()
        self.renewal_link = self.renewal_link.strip()
        self.renewal_link = add_scheme(self.renewal_link)
        if not self.name:
            self.errors["name"] = "Enter a name."
        elif len(self.name) > 200:
            self.errors["name"] = "Use at most 200 characters."
        if not c.valid_type(self.type):
            self.errors["type"] = "Choose a type."
        if len(self.owner) > 100:
            self.errors["owner"] = "Use at most 100 characters."
        expiry = None
        try:
            expiry = datetime.strptime(self.expiry_date, c.DATE_FORMAT).date()  # noqa: DTZ007
            if not 2000 <= expiry.year <= 2200:
                self.errors["expiry_date"] = "Enter a year between 2000 and 2200."
        except ValueError:
            self.errors["expiry_date"] = "Enter a date as YYYY-MM-DD."
        tags = normalize_tags(self.tags.split(","))
        if len(tags) > 20:
            self.errors["tags"] = "Use at most 20 tags."
        if any(len(t) > 40 for t in tags):
            self.errors["tags"] = "Each tag can have at most 40 characters."
        if len(self.notes) > 2000:
            self.errors["notes"] = "Use at most 2000 characters."
        if self.renewal_link:
            u = urlsplit(self.renewal_link)
            if u.scheme not in ("http", "https") or not u.netloc or len(self.renewal_link) > 500:
                self.errors["renewal_link"] = "Enter a full http:// or https:// URL (max 500 characters)."
        thr: list[int] = []
        try:
            thr = c.parse_thresholds(self.thresholds)
        except c.ThresholdError as e:
            self.errors["thresholds"] = str(e)
        self.owner_email = self.owner_email.strip()
        if self.owner_email and (
            len(self.owner_email) > 254 or " " in self.owner_email or "@" not in parseaddr(self.owner_email)[1]
        ):
            self.errors["owner_email"] = "Enter a valid email address or leave it empty."
        cost_minor = 0
        self.currency = self.currency.strip().upper()
        raw_cost = self.cost.strip().replace(",", "").replace(" ", "")
        if raw_cost:
            if not _COST_RE.match(raw_cost):
                self.errors["cost"] = "Enter an amount such as 1200 or 1200.50."
            else:
                cost_minor = round(float(raw_cost) * 100)
        if self.currency and not CURRENCY_RE.match(self.currency):
            self.errors["currency"] = "Use a 3 letter currency code such as USD."
        elif cost_minor and not self.currency:
            self.errors["currency"] = "Choose a currency for the cost."
        clean_attrs: dict[str, str] = {}
        for spec in [*c.TYPE_FIELDS.get(self.type, []), *c.COMMON_FIELDS]:
            val = " ".join(str(self.attrs.get(spec["key"], "")).split())[:200]
            if val and spec["options"] and val not in spec["options"]:
                self.errors[f"attr_{spec['key']}"] = f"Choose one of: {', '.join(spec['options'])}."
            elif val:
                clean_attrs[spec["key"]] = val
        if self.errors or expiry is None:
            return None
        return ItemData(
            name=self.name,
            type=self.type,
            expiry_date=expiry,
            owner=self.owner,
            tags=tags,
            notes=self.notes,
            renewal_link=self.renewal_link,
            thresholds=thr,
            owner_email=self.owner_email,
            cost_minor=cost_minor,
            currency=self.currency if cost_minor else "",
            attrs=clean_attrs,
        )


# --------------------------------------------------------------- accounts

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")


@dataclass
class AccountForm:
    username: str = ""
    email: str = ""
    first_name: str = ""
    last_name: str = ""
    errors: dict[str, str] = field(default_factory=dict)


def missing_character_kinds(password: str) -> list[str]:
    """What a new password still lacks. The live checklist in app.js applies the same four rules."""
    rules = (
        ("a small letter", str.islower),
        ("a capital letter", str.isupper),
        ("a number", str.isdecimal),
        ("a symbol", lambda ch: not (ch.isalnum() or ch.isspace())),
    )
    return [name for name, has in rules if not any(map(has, password))]


def name_errors(first_name: str, last_name: str, required: bool) -> dict[str, str]:
    errs: dict[str, str] = {}
    if required and not first_name:
        errs["first_name"] = "Enter a first name."
    elif len(first_name) > 64:
        errs["first_name"] = "Use at most 64 characters."
    if len(last_name) > 64:
        errs["last_name"] = "Use at most 64 characters."
    return errs


def validate_account(username: str, email: str, password: str, confirm: str, need_password: bool) -> dict[str, str]:
    from ..security import MAX_PASSWORD_LEN, MIN_PASSWORD_LEN

    errs: dict[str, str] = {}
    if not USERNAME_RE.match(username):
        errs["username"] = "Use 3-64 letters, digits, dot, dash or underscore."
    if problem := email_error(email):
        errs["email"] = problem
    if need_password or password:
        if len(password) < MIN_PASSWORD_LEN:
            errs["password"] = "Use at least 12 characters."
        elif len(password) > MAX_PASSWORD_LEN:
            errs["password"] = "Use at most 128 characters."
        elif missing := missing_character_kinds(password):
            errs["password"] = f"Add {', '.join(missing)}."
        elif password != confirm:
            errs["confirm"] = "The passwords do not match."
    return errs


# --------------------------------------------------------------- channels


@dataclass
class ChannelForm:
    kind: str = "webhook"
    id: int = 0
    name: str = ""
    enabled: bool = True
    host: str = ""
    port: str = "587"
    security: str = "starttls"
    username: str = ""
    from_addr: str = ""
    to: str = ""
    cc: str = ""
    bcc: str = ""
    owners: str = ""
    secret_saved: bool = False
    editing: bool = False
    errors: dict[str, str] = field(default_factory=dict)
