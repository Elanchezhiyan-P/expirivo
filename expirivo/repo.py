"""Database access. Every function takes a SQLAlchemy Session; callers own the transaction."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import constants as c
from . import tenancy
from .engine import STATUSES, Status, status_bounds
from .models import (
    Alert,
    ApiToken,
    AuditEntry,
    Channel,
    Identity,
    Item,
    ItemTag,
    Membership,
    Organisation,
    OrgSetting,
    Renewal,
    SavedFilter,
    Setting,
    Target,
    User,
    UserSession,
    now_utc,
)


class NotFoundError(LookupError):
    """The requested row does not exist."""


class ConflictError(ValueError):
    """A uniqueness rule was violated."""


def _now() -> datetime:
    return now_utc()


# ----------------------------------------------------------- organisations


def default_org_id(db: Session) -> int:
    """The first organisation: where server-level configuration and new single sign-on users belong."""
    org = db.scalar(select(func.min(Organisation.id)))
    if org is None:
        raise NotFoundError("no organisation")
    return org


def list_organisation_ids(db: Session) -> list[int]:
    return list(db.scalars(select(Organisation.id).order_by(Organisation.id)))


def create_organisation(db: Session, name: str) -> Organisation:
    org = Organisation(name=name[:100])
    db.add(org)
    db.flush()
    return org


def user_organisations(db: Session, user_id: int) -> list[tuple[int, str]]:
    """Every organisation this person belongs to, oldest first."""
    stmt = (
        select(Organisation.id, Organisation.name)
        .join(Membership, Membership.org_id == Organisation.id)
        .where(Membership.user_id == user_id)
        .order_by(Organisation.id)
    )
    with tenancy.system(db):
        return [(i, n) for i, n in db.execute(stmt).all()]


def add_member(db: Session, org_id: int, user: User, role: str) -> None:
    with tenancy.system(db):
        if db.get(Membership, (org_id, user.id)):
            raise ConflictError("already a member")
        db.add(Membership(org_id=org_id, user_id=user.id, role=role))
        db.flush()
    db.expire(user, ["memberships"])


def set_role(db: Session, user: User, role: str) -> None:
    """Change the person's role in the session's organisation."""
    user.memberships[0].role = role
    db.flush()


def _new_member_org(db: Session) -> int:
    scope = tenancy.scope_of(db)
    return scope if isinstance(scope, int) else default_org_id(db)


# ---------------------------------------------------------------- settings


def get_setting(db: Session, key: str, default: str = "") -> str:
    """A setting of the session's organisation."""
    row = db.scalar(select(OrgSetting).where(OrgSetting.key == key))
    return row.value if row else default


def set_setting(db: Session, key: str, value: str) -> None:
    row = db.scalar(select(OrgSetting).where(OrgSetting.key == key))
    if row:
        row.value = value
    else:
        db.add(OrgSetting(key=key, value=value))
    db.flush()


def delete_setting(db: Session, key: str) -> bool:
    row = db.scalar(select(OrgSetting).where(OrgSetting.key == key))
    if row:
        db.delete(row)
        db.flush()
    return row is not None


def settings_everywhere(db: Session, key: str) -> list[OrgSetting]:
    """One setting as every organisation has it (calendar feed lookup, key rotation)."""
    with tenancy.system(db):
        return list(db.scalars(select(OrgSetting).where(OrgSetting.key == key).order_by(OrgSetting.org_id)))


def get_global_setting(db: Session, key: str, default: str = "") -> str:
    row = db.get(Setting, key)
    return row.value if row else default


def set_global_setting(db: Session, key: str, value: str) -> None:
    row = db.get(Setting, key)
    if row:
        row.value = value
    else:
        db.add(Setting(key=key, value=value))
    db.flush()


# ------------------------------------------------------------------- users


def count_users(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(User)) or 0


def create_first_admin(db: Session, username: str, email: str, password_hash: str) -> User:
    """Create the admin only if no user exists; raises ConflictError once setup is done."""
    if count_users(db) > 0:
        raise ConflictError("setup already completed")
    return create_user(db, username, email, password_hash, c.ROLE_ADMIN)


def create_user(db: Session, username: str, email: str, password_hash: str, role: str) -> User:
    """A new account that is a member of the session's organisation."""
    if get_user_by_username(db, username):
        raise ConflictError("username taken")
    user = User(username=username, email=email, password_hash=password_hash, disabled=False)
    user.memberships.append(Membership(org_id=_new_member_org(db), role=role))
    db.add(user)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise ConflictError("username taken") from e
    return user


def get_user(db: Session, user_id: int) -> User | None:
    """Any account. Use ``get_member`` for anything an organisation's administrator does."""
    return db.get(User, user_id)


def get_member(db: Session, user_id: int) -> User | None:
    return db.scalar(select(User).join(User.memberships).where(User.id == user_id))


def is_shared_account(db: Session, user_id: int) -> bool:
    """True when the person also belongs to another organisation."""
    return len(user_organisations(db, user_id)) > 1


def get_user_by_username(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(func.lower(User.username) == username.lower()))


def owner_key_matches(owner: str, username: str, email: str, name: str = "") -> bool:
    """True when a free-text owner names this person: username, email, ``first last`` for ``first.last@``,
    or the name on their account."""
    key = " ".join(owner.lower().split())
    if not key:
        return False
    dotted = key.replace(" ", ".")
    local = email.lower().split("@")[0] if email else ""
    return key in (username.lower(), email.lower(), " ".join(name.lower().split())) or dotted in (
        username.lower(),
        local,
    )


def resolve_owner_email(db: Session, owner: str) -> str:
    """The email of the active user an owner name refers to, or an empty string.

    Usernames and emails are unique; a name shared by two people picks neither of them.
    """
    stmt = select(User).join(User.memberships).where(User.disabled.is_(False), User.email != "")
    users = list(db.scalars(stmt))
    for u in users:
        if owner_key_matches(owner, u.username, u.email):
            return u.email
    named = [u.email for u in users if owner_key_matches(owner, u.username, u.email, u.display_name)]
    return named[0] if len(named) == 1 else ""


def list_users(db: Session) -> list[User]:
    return list(db.scalars(select(User).join(User.memberships).order_by(func.lower(User.username))))


def count_active_admins(db: Session) -> int:
    stmt = (
        select(func.count())
        .select_from(User)
        .join(Membership, Membership.user_id == User.id)
        .where(Membership.role == c.ROLE_ADMIN, User.disabled.is_(False))
    )
    return db.scalar(stmt) or 0


def set_user_disabled(db: Session, user: User, disabled: bool) -> None:
    user.disabled = disabled
    if disabled:
        delete_user_sessions(db, user.id)
    db.flush()


# ---------------------------------------------------------------- sessions


def create_session(
    db: Session,
    token_hash: str,
    user_id: int,
    ttl_seconds: int,
    *,
    ip: str = "",
    user_agent: str = "",
    org_id: int | None = None,
) -> None:
    now = _now()
    db.add(
        UserSession(
            token_hash=token_hash,
            user_id=user_id,
            created_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
            ip=ip[:64],
            user_agent=user_agent[:200],
            org_id=org_id,
        )
    )
    db.flush()


def list_user_sessions(db: Session, user_id: int) -> list[UserSession]:
    stmt = (
        select(UserSession)
        .where(UserSession.user_id == user_id, UserSession.expires_at > _now())
        .order_by(UserSession.created_at.desc())
    )
    return list(db.scalars(stmt))


def delete_user_session_by_id(db: Session, user_id: int, session_id: str) -> bool:
    """Revoke one of a user's own sessions. session_id is the stored token hash (never the cookie value)."""
    res = db.execute(delete(UserSession).where(UserSession.user_id == user_id, UserSession.token_hash == session_id))
    return bool(res.rowcount)


def get_session_user(db: Session, token_hash: str) -> User | None:
    return db.scalar(
        select(User)
        .join(UserSession, UserSession.user_id == User.id)
        .where(UserSession.token_hash == token_hash, UserSession.expires_at > _now(), User.disabled.is_(False))
    )


def get_session(db: Session, token_hash: str) -> UserSession | None:
    return db.scalar(select(UserSession).where(UserSession.token_hash == token_hash, UserSession.expires_at > _now()))


def delete_session(db: Session, token_hash: str) -> None:
    db.execute(delete(UserSession).where(UserSession.token_hash == token_hash))


def delete_user_sessions(db: Session, user_id: int) -> None:
    db.execute(delete(UserSession).where(UserSession.user_id == user_id))


def delete_other_sessions(db: Session, user_id: int, keep_token_hash: str) -> None:
    """Sign a user out everywhere except the session identified by keep_token_hash."""
    db.execute(delete(UserSession).where(UserSession.user_id == user_id, UserSession.token_hash != keep_token_hash))


def email_in_use(db: Session, email: str, exclude_user_id: int) -> bool:
    """True when another user already has this email (case-insensitive)."""
    stmt = select(User.id).where(User.email != "", func.lower(User.email) == email.lower(), User.id != exclude_user_id)
    return db.scalars(stmt).first() is not None


def purge_expired_sessions(db: Session) -> None:
    db.execute(delete(UserSession).where(UserSession.expires_at <= _now()))


# ------------------------------------------------------------------- items


@dataclass
class ItemData:
    """Item fields shared by the UI, sources and the API."""

    name: str
    type: str
    expiry_date: date
    owner: str = ""
    tags: list[str] = field(default_factory=list)
    notes: str = ""
    renewal_link: str = ""
    thresholds: list[int] = field(default_factory=list)
    external_id: str = ""
    # None means "leave as it is": sources and the API do not know these fields
    owner_email: str | None = None
    cost_minor: int | None = None
    currency: str | None = None
    attrs: dict | None = None


def normalize_tags(tags: list[str]) -> list[str]:
    return sorted({t.strip().lower() for t in tags if t.strip()})


def _apply(item: Item, d: ItemData) -> None:
    item.name, item.type, item.owner = d.name, d.type, d.owner
    item.expiry_date, item.notes, item.renewal_link = d.expiry_date, d.notes, d.renewal_link
    item.thresholds = c.format_thresholds(d.thresholds)
    if d.owner_email is not None:
        item.owner_email = d.owner_email
    if d.cost_minor is not None:
        item.cost_minor = d.cost_minor
    if d.currency is not None:
        item.currency = d.currency
    if d.attrs is not None:
        item.attrs = d.attrs
    item.updated_at = _now()
    wanted = normalize_tags(d.tags)
    item.tag_rows = [t for t in item.tag_rows if t.tag in wanted]
    have = {t.tag for t in item.tag_rows}
    item.tag_rows.extend(ItemTag(tag=t) for t in wanted if t not in have)


def create_item(db: Session, d: ItemData, source: str = c.SOURCE_UI) -> Item:
    now = _now()
    item = Item(
        source=source,
        external_id=d.external_id,
        created_at=now,
        updated_at=now,
        name=d.name,
        type=d.type,
        expiry_date=d.expiry_date,
    )
    _apply(item, d)
    db.add(item)
    db.flush()
    return item


def update_item(db: Session, item: Item, d: ItemData) -> Item:
    _apply(item, d)
    db.flush()
    return item


def delete_item(db: Session, item: Item) -> None:
    db.delete(item)
    db.flush()


def get_item(db: Session, item_id: int) -> Item | None:
    return db.get(Item, item_id)


def get_item_by_external(db: Session, source: str, external_id: str) -> Item | None:
    return db.scalar(select(Item).where(Item.source == source, Item.external_id == external_id))


def all_items(db: Session) -> list[Item]:
    """Every active (not archived) item, soonest first."""
    return list(db.scalars(select(Item).where(Item.archived_at.is_(None)).order_by(Item.expiry_date, Item.id)))


def items_between(db: Session, start: date, end: date) -> list[Item]:
    """Active items whose expiry date falls in [start, end], soonest first."""
    stmt = (
        select(Item)
        .where(Item.archived_at.is_(None), Item.expiry_date >= start, Item.expiry_date <= end)
        .order_by(Item.expiry_date, Item.id)
    )
    return list(db.scalars(stmt))


def set_archived(db: Session, item: Item, archived: bool) -> None:
    item.archived_at = _now() if archived else None
    item.updated_at = _now()
    db.flush()


@dataclass
class ListFilter:
    q: str = ""
    type: str = ""
    tag: str = ""
    owner: str = ""
    status: Status | None = None
    archived: bool = False
    mine_names: list[str] = field(default_factory=list)  # lower-cased owner names or emails of "my items"
    sort: str = "expiry"
    page: int = 1
    page_size: int = 25
    today: date = field(default_factory=date.today)


def _escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _conditions(f: ListFilter) -> list:
    conds = [Item.archived_at.is_not(None) if f.archived else Item.archived_at.is_(None)]
    if f.mine_names:
        conds.append(or_(func.lower(Item.owner).in_(f.mine_names), func.lower(Item.owner_email).in_(f.mine_names)))
    if f.q.strip():
        like = f"%{_escape_like(f.q.strip().lower())}%"
        conds.append(
            or_(
                func.lower(Item.name).like(like, escape="\\"),
                func.lower(Item.owner).like(like, escape="\\"),
                func.lower(Item.notes).like(like, escape="\\"),
            )
        )
    if f.type:
        conds.append(Item.type == f.type)
    if f.owner:
        conds.append(Item.owner == f.owner)
    if f.tag:
        conds.append(Item.id.in_(select(ItemTag.item_id).where(ItemTag.tag == f.tag.lower())))
    if f.status:
        lo, hi = status_bounds(f.status, f.today)
        if lo:
            conds.append(Item.expiry_date >= lo)
        if hi:
            conds.append(Item.expiry_date <= hi)
    return conds


_ORDER = {
    "expiry": (Item.expiry_date.asc(), Item.id.asc()),
    "-expiry": (Item.expiry_date.desc(), Item.id.desc()),
    "name": (func.lower(Item.name).asc(), Item.id.asc()),
    "-name": (func.lower(Item.name).desc(), Item.id.desc()),
    "owner": (func.lower(Item.owner).asc(), Item.expiry_date.asc(), Item.id.asc()),
    "-owner": (func.lower(Item.owner).desc(), Item.expiry_date.asc(), Item.id.asc()),
}
SORTS = tuple(_ORDER)


def list_items(db: Session, f: ListFilter) -> tuple[list[Item], int]:
    conds = _conditions(f)
    total = db.scalar(select(func.count()).select_from(Item).where(*conds)) or 0
    page = max(f.page, 1)
    stmt = (
        select(Item)
        .where(*conds)
        .order_by(*_ORDER.get(f.sort, _ORDER["expiry"]))
        .limit(f.page_size)
        .offset((page - 1) * f.page_size)
    )
    return list(db.scalars(stmt)), total


def status_counts(db: Session, today: date) -> dict[Status, int]:
    out: dict[Status, int] = {}
    for st in STATUSES:
        out[st] = (
            db.scalar(select(func.count()).select_from(Item).where(*_conditions(ListFilter(status=st, today=today))))
            or 0
        )
    return out


def expiry_summary(db: Session, today: date, months: int = 6) -> dict:
    """Counts for the dashboard: items per calendar month for the next ``months`` months, and per type."""
    buckets = [0] * months
    earlier = later = 0
    types: dict[str, int] = {}
    spend_year: dict[str, int] = {}
    spend_90: dict[str, int] = {}
    year_end, d90 = today + timedelta(days=365), today + timedelta(days=90)
    rows = db.execute(
        select(Item.expiry_date, Item.type, Item.cost_minor, Item.currency).where(Item.archived_at.is_(None))
    ).all()
    for d, t, cost, cur in rows:
        types[t] = types.get(t, 0) + 1
        if cost and today <= d <= year_end:
            spend_year[cur] = spend_year.get(cur, 0) + cost
            if d <= d90:
                spend_90[cur] = spend_90.get(cur, 0) + cost
        idx = (d.year - today.year) * 12 + d.month - today.month
        if idx < 0:
            earlier += 1
        elif idx >= months:
            later += 1
        else:
            buckets[idx] += 1
    labels = []
    for i in range(months):
        total = today.year * 12 + today.month - 1 + i
        y, m = divmod(total, 12)
        labels.append(date(y, m + 1, 1))
    return {
        "months": list(zip(labels, buckets, strict=True)),
        "earlier": earlier,
        "later": later,
        "spend_year": sorted(spend_year.items()),
        "spend_90": sorted(spend_90.items()),
        "types": sorted(types.items(), key=lambda kv: (-kv[1], kv[0])),
    }


def set_owner(db: Session, item: Item, owner: str) -> None:
    item.owner = owner
    item.updated_at = _now()
    db.flush()


def facets(db: Session) -> tuple[list[str], list[str]]:
    owners = list(db.scalars(select(Item.owner).where(Item.owner != "").distinct().order_by(Item.owner)))
    tags = list(db.scalars(select(ItemTag.tag).distinct().order_by(ItemTag.tag)))
    return owners, tags


# ------------------------------------------------------------------ alerts


def alert_state(db: Session, item_id: int, threshold: int, expiry: date, channel_id: int, recipient: str = "") -> str:
    row = db.scalar(
        select(Alert).where(
            Alert.item_id == item_id,
            Alert.threshold == threshold,
            Alert.expiry_date == expiry,
            Alert.channel_id == channel_id,
            Alert.recipient == recipient,
        )
    )
    return row.status if row else ""


def record_alert(
    db: Session,
    item_id: int,
    threshold: int,
    expiry: date,
    channel_id: int,
    status: str,
    error: str = "",
    recipient: str = "",
) -> None:
    """Store a delivery outcome. A failed row is overwritten by a retry; a sent row is never downgraded."""
    row = db.scalar(
        select(Alert).where(
            Alert.item_id == item_id,
            Alert.threshold == threshold,
            Alert.expiry_date == expiry,
            Alert.channel_id == channel_id,
            Alert.recipient == recipient,
        )
    )
    if row is None:
        db.add(
            Alert(
                item_id=item_id,
                threshold=threshold,
                expiry_date=expiry,
                channel_id=channel_id,
                status=status,
                error=error[:300],
                attempts=1,
                sent_at=_now(),
                recipient=recipient,
            )
        )
    elif row.status != c.ALERT_SENT:
        row.status, row.error, row.sent_at = status, error[:300], _now()
        row.attempts += 1
    db.flush()


def list_alerts(db: Session, item_id: int) -> list[Alert]:
    return list(
        db.scalars(select(Alert).where(Alert.item_id == item_id).order_by(Alert.sent_at.desc(), Alert.id.desc()))
    )


def alert_page(db: Session, status: str, page: int, page_size: int) -> tuple[list[tuple[Alert, str]], int]:
    """Alerts newest first with the item name (kept as text if the item is gone), optionally only one status."""
    conds = [Alert.status == status] if status in (c.ALERT_SENT, c.ALERT_FAILED) else []
    total = db.scalar(select(func.count()).select_from(Alert).where(*conds)) or 0
    stmt = (
        select(Alert, Item.name)
        .join(Item, Item.id == Alert.item_id)
        .where(*conds)
        .order_by(Alert.sent_at.desc(), Alert.id.desc())
        .limit(page_size)
        .offset((max(page, 1) - 1) * page_size)
    )
    return [(a, name) for a, name in db.execute(stmt).all()], total


# --------------------------------------------------------------- channels


def create_channel(db: Session, name: str, kind: str, config: dict, secret_enc: str, enabled: bool) -> Channel:
    if db.scalar(select(Channel).where(Channel.name == name)):
        raise ConflictError("channel name taken")
    ch = Channel(name=name, kind=kind, config=config, secret_enc=secret_enc, enabled=enabled)
    db.add(ch)
    db.flush()
    return ch


def update_channel(db: Session, ch: Channel, name: str, config: dict, secret_enc: str, enabled: bool) -> Channel:
    other = db.scalar(select(Channel).where(Channel.name == name, Channel.id != ch.id))
    if other:
        raise ConflictError("channel name taken")
    ch.name, ch.config, ch.secret_enc, ch.enabled = name, config, secret_enc, enabled
    db.flush()
    return ch


def get_channel(db: Session, channel_id: int) -> Channel | None:
    return db.get(Channel, channel_id)


def list_channels(db: Session, enabled_only: bool = False) -> list[Channel]:
    stmt = select(Channel).order_by(Channel.id)
    if enabled_only:
        stmt = stmt.where(Channel.enabled.is_(True))
    return list(db.scalars(stmt))


def delete_channel(db: Session, ch: Channel) -> None:
    db.delete(ch)
    db.flush()


# ---------------------------------------------------------------- targets


def create_target(db: Session, kind: str, value: str, owner: str, tags: list[str]) -> Target:
    if db.scalar(select(Target).where(Target.kind == kind, Target.value == value)):
        raise ConflictError("target exists")
    t = Target(kind=kind, value=value, owner=owner, tags=",".join(normalize_tags(tags)), last_error="")
    db.add(t)
    db.flush()
    return t


def list_targets(db: Session, kind: str) -> list[Target]:
    return list(db.scalars(select(Target).where(Target.kind == kind).order_by(Target.value)))


def count_targets(db: Session, kind: str) -> int:
    return db.scalar(select(func.count()).select_from(Target).where(Target.kind == kind)) or 0


def get_target(db: Session, target_id: int) -> Target | None:
    return db.get(Target, target_id)


def delete_target(db: Session, t: Target) -> None:
    db.delete(t)
    db.flush()


def record_target_result(db: Session, target_id: int, error: str) -> None:
    db.execute(update(Target).where(Target.id == target_id).values(last_checked=_now(), last_error=error[:300]))


# ------------------------------------------------------------ source sync


@dataclass
class SyncResult:
    added: int = 0
    updated: int = 0
    removed: int = 0


def sync_source(db: Session, source: str, found: list[ItemData], keep: list[str] | None = None) -> SyncResult:
    """Make the items of ``source`` match ``found`` (plus ``keep``: ids whose lookup failed).

    Items are matched by external id so database ids and alert history survive.
    """
    res = SyncResult()
    existing = {i.external_id: i for i in db.scalars(select(Item).where(Item.source == source))}
    seen = set(keep or [])
    added: set[str] = set()
    for d in found:
        if not d.external_id or d.external_id in added:
            continue
        added.add(d.external_id)
        seen.add(d.external_id)
        if d.external_id in existing:
            _apply(existing[d.external_id], d)
            res.updated += 1
        else:
            create_item(db, d, source)
            res.added += 1
    for ext, item in existing.items():
        if ext not in seen:
            db.delete(item)
            res.removed += 1
    db.flush()
    return res


def upsert_external(db: Session, source: str, d: ItemData) -> tuple[Item, bool]:
    """Create or update the single item of ``source`` with ``d.external_id``; returns (item, created)."""
    item = get_item_by_external(db, source, d.external_id)
    if item:
        _apply(item, d)
        db.flush()
        return item, False
    return create_item(db, d, source), True


# ------------------------------------------------------------ OIDC / API


def get_user_by_identity(db: Session, issuer: str, subject: str) -> User | None:
    return db.scalar(
        select(User)
        .join(Identity, Identity.user_id == User.id)
        .where(Identity.issuer == issuer, Identity.subject == subject)
    )


def get_user_by_unique_email(db: Session, email: str) -> User | None:
    """The only user with this email, or None when there is none or more than one."""
    rows = list(db.scalars(select(User).where(User.email != "", func.lower(User.email) == email.lower())))
    return rows[0] if len(rows) == 1 else None


def link_identity(db: Session, issuer: str, subject: str, user_id: int) -> None:
    if db.get(Identity, (issuer, subject)):
        return
    db.add(Identity(issuer=issuer, subject=subject, user_id=user_id))
    db.flush()


def create_oidc_user(db: Session, base_username: str, email: str, issuer: str, subject: str) -> User:
    username = base_username
    for i in range(2, 52):
        if not get_user_by_username(db, username):
            break
        username = f"{base_username}-{i}"
    else:
        raise ConflictError("no free username")
    user = User(username=username, email=email, password_hash="", disabled=False)
    user.memberships.append(Membership(org_id=default_org_id(db), role=c.ROLE_USER))
    db.add(user)
    db.flush()
    db.add(Identity(issuer=issuer, subject=subject, user_id=user.id))
    db.flush()
    return user


def create_api_token(db: Session, name: str, token_hash: str, scope: str, created_by: int) -> ApiToken:
    tok = ApiToken(name=name, token_hash=token_hash, scope=scope, created_by=created_by)
    db.add(tok)
    db.flush()
    return tok


def get_api_token_by_hash(db: Session, token_hash: str) -> ApiToken | None:
    with tenancy.system(db):  # the token says which organisation is calling
        return db.scalar(select(ApiToken).where(ApiToken.token_hash == token_hash))


def touch_api_token(db: Session, tok: ApiToken) -> None:
    now = _now()
    if tok.last_used_at is None or now - tok.last_used_at > timedelta(seconds=60):
        tok.last_used_at = now
        db.flush()


def list_api_tokens(db: Session) -> list[ApiToken]:
    return list(db.scalars(select(ApiToken).order_by(ApiToken.id.desc())))


def delete_api_token(db: Session, token_id: int) -> None:
    db.execute(delete(ApiToken).where(ApiToken.id == token_id))


# ----------------------------------------------------------- renew, snooze


def renew_item(db: Session, item: Item, new_expiry: date, by: str) -> Renewal:
    """Move the expiry date and keep the old one in the renewal history. A renewal ends any snooze."""
    row = Renewal(item_id=item.id, old_expiry=item.expiry_date, new_expiry=new_expiry, renewed_by=by[:64])
    db.add(row)
    item.expiry_date = new_expiry
    item.snoozed_until = None
    item.updated_at = _now()
    db.flush()
    return row


def list_renewals(db: Session, item_id: int) -> list[Renewal]:
    return list(db.scalars(select(Renewal).where(Renewal.item_id == item_id).order_by(Renewal.id.desc())))


def snooze_item(db: Session, item: Item, until: date | None) -> None:
    item.snoozed_until = until
    item.updated_at = _now()
    db.flush()


# --------------------------------------------------------------- audit log


def add_audit(db: Session, actor: str, action: str, target: str = "", detail: str = "") -> None:
    db.add(AuditEntry(actor=actor[:64], action=action[:40], target=target[:200], detail=detail[:2000]))
    db.flush()


def list_audit(db: Session, limit: int, offset: int = 0) -> tuple[list[AuditEntry], int]:
    total = db.scalar(select(func.count()).select_from(AuditEntry)) or 0
    stmt = select(AuditEntry).order_by(AuditEntry.id.desc()).limit(limit).offset(offset)
    return list(db.scalars(stmt)), total


# ----------------------------------------------------------- saved filters


def list_saved_filters(db: Session, user_id: int) -> list[SavedFilter]:
    return list(
        db.scalars(select(SavedFilter).where(SavedFilter.user_id == user_id).order_by(func.lower(SavedFilter.name)))
    )


def save_filter(db: Session, user_id: int, name: str, query: str) -> SavedFilter:
    row = db.scalar(select(SavedFilter).where(SavedFilter.user_id == user_id, SavedFilter.name == name))
    if row:
        row.query = query
    else:
        row = SavedFilter(user_id=user_id, name=name, query=query)
        db.add(row)
    db.flush()
    return row


def delete_saved_filter(db: Session, user_id: int, filter_id: int) -> bool:
    res = db.execute(delete(SavedFilter).where(SavedFilter.user_id == user_id, SavedFilter.id == filter_id))
    return bool(res.rowcount)


# ---------------------------------------------------------------- two-factor


def set_totp(db: Session, user: User, secret_enc: str, enabled: bool, last_step: int = 0) -> None:
    user.totp_secret_enc, user.totp_enabled, user.totp_last_step = secret_enc, enabled, last_step
    db.flush()


# ----------------------------------------------- pending two-factor logins

PENDING_2FA = "p2fa:"  # settings.key is 64 characters: prefix plus 40 hex characters of the token hash


def start_pending_2fa(db: Session, token_hash: str, user_id: int, expires_ts: float) -> None:
    set_global_setting(db, PENDING_2FA + token_hash[:40], f"{user_id}|{int(expires_ts)}")


def get_pending_2fa(db: Session, token_hash: str, now_ts: float) -> int | None:
    raw = get_global_setting(db, PENDING_2FA + token_hash[:40])
    try:
        user_id, expires = raw.split("|")
        return int(user_id) if int(expires) > now_ts else None
    except ValueError:
        return None


def end_pending_2fa(db: Session, token_hash: str) -> None:
    db.execute(delete(Setting).where(Setting.key == PENDING_2FA + token_hash[:40]))


def purge_pending_2fa(db: Session, now_ts: float) -> None:
    for row in list(db.scalars(select(Setting).where(Setting.key.like(PENDING_2FA + "%")))):
        try:
            if int(row.value.split("|")[1]) <= now_ts:
                db.delete(row)
        except (IndexError, ValueError):
            db.delete(row)


RECOVERY = "recovery:"


def set_recovery_hashes(db: Session, user_id: int, hashes: list[str]) -> None:
    set_global_setting(db, f"{RECOVERY}{user_id}", "\n".join(hashes))


def get_recovery_hashes(db: Session, user_id: int) -> list[str]:
    return [h for h in get_global_setting(db, f"{RECOVERY}{user_id}").split("\n") if h]


# ------------------------------------------------------------------ health


def channel_last_alerts(db: Session) -> dict[int, Alert]:
    """The most recent alert row for each channel."""
    out: dict[int, Alert] = {}
    for a in db.scalars(select(Alert).order_by(Alert.sent_at.asc(), Alert.id.asc())):
        out[a.channel_id] = a
    return out


def recent_failed_alerts(db: Session, limit: int = 10) -> list[Alert]:
    stmt = select(Alert).where(Alert.status == c.ALERT_FAILED).order_by(Alert.sent_at.desc()).limit(limit)
    return list(db.scalars(stmt))


def targets_with_errors(db: Session) -> list[Target]:
    return list(db.scalars(select(Target).where(Target.last_error != "").order_by(Target.id)))
