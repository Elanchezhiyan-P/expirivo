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
        )


# --------------------------------------------------------------- accounts

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")


@dataclass
class AccountForm:
    username: str = ""
    email: str = ""
    errors: dict[str, str] = field(default_factory=dict)


def validate_account(username: str, email: str, password: str, confirm: str, need_password: bool) -> dict[str, str]:
    from ..security import MAX_PASSWORD_LEN, MIN_PASSWORD_LEN

    errs: dict[str, str] = {}
    if not USERNAME_RE.match(username):
        errs["username"] = "Use 3-64 letters, digits, dot, dash or underscore."
    if email and ("@" not in parseaddr(email)[1] or len(email) > 254):
        errs["email"] = "Enter a valid email address or leave it empty."
    if need_password or password:
        if len(password) < MIN_PASSWORD_LEN:
            errs["password"] = "Use at least 12 characters."
        elif len(password) > MAX_PASSWORD_LEN:
            errs["password"] = "Use at most 128 characters."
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
