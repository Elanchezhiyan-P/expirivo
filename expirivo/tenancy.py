"""Tenant isolation. A session is scoped to one organisation and sees only that organisation's rows.

Every query on a ``TenantMixin`` model is filtered to the session's scope, and new rows are stamped
with it. An unscoped session sees no tenant rows at all. ``SYSTEM`` is for the few operations that
must span organisations (finding a token, the scheduler's list of work, key rotation).

PostgreSQL enforces the same rule a second time with row level security (migration 0007), which
reads the ``app.org_id`` setting written here.
"""

from __future__ import annotations

from contextlib import contextmanager

from sqlalchemy import ForeignKey, event, text
from sqlalchemy.orm import Mapped, Session, mapped_column, with_loader_criteria

SYSTEM = "*"
_KEY = "org_id"
_NOBODY = -1  # no organisation has this id


class TenantError(RuntimeError):
    """A row would be written outside the session's organisation."""


class TenantMixin:
    """Rows that belong to one organisation."""

    org_id: Mapped[int] = mapped_column(ForeignKey("organisations.id", ondelete="CASCADE"), index=True)


def scope_of(session: Session) -> int | str | None:
    return session.info.get(_KEY)


def _announce(connection, scope: int | str | None) -> None:  # noqa: ANN001
    """Tell PostgreSQL who is asking, for the current transaction only."""
    if connection.dialect.name == "postgresql":
        value = "" if scope is None else str(scope)
        connection.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": value})


def set_scope(session: Session, scope: int | str | None) -> None:
    """Point the session at one organisation (or ``SYSTEM``, or nothing)."""
    changed = session.info.get(_KEY) != scope
    session.info[_KEY] = scope
    if session.in_transaction():
        _announce(session.connection(), scope)
    if changed:
        # A person's memberships were loaded under the old scope. Read them again now: a page can
        # still be rendered after the session has closed, when nothing more can be loaded.
        for obj in list(session.identity_map.values()):
            if "memberships" in obj.__dict__:
                session.refresh(obj, ["memberships"])


@contextmanager
def system(session: Session):
    """Look across organisations for one lookup, then return to the previous scope."""
    old = scope_of(session)
    session.info[_KEY] = SYSTEM
    if session.in_transaction():
        _announce(session.connection(), SYSTEM)
    try:
        yield session
    finally:
        session.info[_KEY] = old
        if session.in_transaction():
            _announce(session.connection(), old)


@event.listens_for(Session, "after_begin")
def _on_begin(session, _transaction, connection) -> None:  # noqa: ANN001
    _announce(connection, scope_of(session))


@event.listens_for(Session, "do_orm_execute")
def _filter(state) -> None:  # noqa: ANN001
    scope = scope_of(state.session)
    if scope == SYSTEM or not (state.is_select or state.is_update or state.is_delete):
        return
    org = _NOBODY if scope is None else scope
    state.statement = state.statement.options(
        with_loader_criteria(TenantMixin, lambda cls: cls.org_id == org, include_aliases=True)
    )


@event.listens_for(Session, "before_flush")
def _stamp(session, _context, _instances) -> None:  # noqa: ANN001
    scope = scope_of(session)
    for obj in session.new:
        if not isinstance(obj, TenantMixin):
            continue
        if obj.org_id is None:
            if not isinstance(scope, int):
                raise TenantError(f"{type(obj).__name__} has no organisation")
            obj.org_id = scope
        elif isinstance(scope, int) and obj.org_id != scope:
            raise TenantError(f"{type(obj).__name__} belongs to another organisation")
