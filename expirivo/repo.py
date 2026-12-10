"""Database access. Every function takes a SQLAlchemy Session; callers own the transaction."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import constants as c
from .engine import STATUSES, Status, status_bounds
from .models import (
    Alert,
    ApiToken,
    Channel,
    Identity,
    Item,
    ItemTag,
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


# ---------------------------------------------------------------- settings


def get_setting(db: Session, key: str, default: str = "") -> str:
    row = db.get(Setting, key)
    return row.value if row else default


def set_setting(db: Session, key: str, value: str) -> None:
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
    if get_user_by_username(db, username):
        raise ConflictError("username taken")
    user = User(username=username, email=email, password_hash=password_hash, role=role, disabled=False)
    db.add(user)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise ConflictError("username taken") from e
    return user


def get_user(db: Session, user_id: int) -> User | None:
    return db.get(User, user_id)


def get_user_by_username(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(func.lower(User.username) == username.lower()))


def list_users(db: Session) -> list[User]:
    return list(db.scalars(select(User).order_by(func.lower(User.username))))


def count_active_admins(db: Session) -> int:
    return (
        db.scalar(select(func.count()).select_from(User).where(User.role == c.ROLE_ADMIN, User.disabled.is_(False)))
        or 0
    )


def set_user_disabled(db: Session, user: User, disabled: bool) -> None:
    user.disabled = disabled
    if disabled:
        delete_user_sessions(db, user.id)
    db.flush()


# ---------------------------------------------------------------- sessions


def create_session(db: Session, token_hash: str, user_id: int, ttl_seconds: int) -> None:
    now = _now()
    db.add(
        UserSession(
            token_hash=token_hash, user_id=user_id, created_at=now, expires_at=now + timedelta(seconds=ttl_seconds)
        )
    )
    db.flush()


def get_session_user(db: Session, token_hash: str) -> User | None:
    return db.scalar(
        select(User)
        .join(UserSession, UserSession.user_id == User.id)
        .where(UserSession.token_hash == token_hash, UserSession.expires_at > _now(), User.disabled.is_(False))
    )


def delete_session(db: Session, token_hash: str) -> None:
    db.execute(delete(UserSession).where(UserSession.token_hash == token_hash))


def delete_user_sessions(db: Session, user_id: int) -> None:
    db.execute(delete(UserSession).where(UserSession.user_id == user_id))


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


def normalize_tags(tags: list[str]) -> list[str]:
    return sorted({t.strip().lower() for t in tags if t.strip()})


def _apply(item: Item, d: ItemData) -> None:
    item.name, item.type, item.owner = d.name, d.type, d.owner
    item.expiry_date, item.notes, item.renewal_link = d.expiry_date, d.notes, d.renewal_link
    item.thresholds = c.format_thresholds(d.thresholds)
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
    return list(db.scalars(select(Item).order_by(Item.expiry_date, Item.id)))


@dataclass
class ListFilter:
    q: str = ""
    type: str = ""
    tag: str = ""
    owner: str = ""
    status: Status | None = None
    sort: str = "expiry"
    page: int = 1
    page_size: int = 25
    today: date = field(default_factory=date.today)


def _escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _conditions(f: ListFilter) -> list:
    conds = []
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
}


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


def facets(db: Session) -> tuple[list[str], list[str]]:
    owners = list(db.scalars(select(Item.owner).where(Item.owner != "").distinct().order_by(Item.owner)))
    tags = list(db.scalars(select(ItemTag.tag).distinct().order_by(ItemTag.tag)))
    return owners, tags


# ------------------------------------------------------------------ alerts


def alert_state(db: Session, item_id: int, threshold: int, expiry: date, channel_id: int) -> str:
    row = db.scalar(
        select(Alert).where(
            Alert.item_id == item_id,
            Alert.threshold == threshold,
            Alert.expiry_date == expiry,
            Alert.channel_id == channel_id,
        )
    )
    return row.status if row else ""


def record_alert(
    db: Session, item_id: int, threshold: int, expiry: date, channel_id: int, status: str, error: str = ""
) -> None:
    """Store a delivery outcome. A failed row is overwritten by a retry; a sent row is never downgraded."""
    row = db.scalar(
        select(Alert).where(
            Alert.item_id == item_id,
            Alert.threshold == threshold,
            Alert.expiry_date == expiry,
            Alert.channel_id == channel_id,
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
    user = User(username=username, email=email, password_hash="", role=c.ROLE_USER, disabled=False)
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
