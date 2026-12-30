"""Engine and session handling, and schema migrations applied at startup."""

from __future__ import annotations

import logging
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config as AlembicConfig
from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

MIGRATIONS_DIR = Path(__file__).parent / "migrations"
RUN_LOCK_KEY = 0x45585052  # "EXPR": first half of the PostgreSQL advisory lock key, the schema is the second

log = logging.getLogger("expirivo.db")
_local_locks: dict[str, threading.Lock] = {}
_local_locks_guard = threading.Lock()


class RunLockedError(Exception):
    """Another runner is evaluating this database."""


def normalise_url(url: str) -> str:
    """Accept the common postgres:// and postgresql:// forms and use the psycopg 3 driver."""
    if url.startswith("postgres://"):
        url = "postgresql://" + url.removeprefix("postgres://")
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url.removeprefix("postgresql://")
    return url


def make_engine(url: str, *, schema: str | None = None) -> Engine:
    """Create an engine. ``schema`` pins a PostgreSQL search_path (used by tests)."""
    url = normalise_url(url)
    kwargs: dict = {"pool_pre_ping": True, "future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    elif schema:
        kwargs["connect_args"] = {"options": f"-csearch_path={schema}"}
    engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _record):  # noqa: ANN001
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            # Several worker processes (Passenger) may share the file: WAL plus a busy timeout.
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.close()

    return engine


def make_session_factory(engine: Engine, *, org_id: int | None = None) -> sessionmaker[Session]:
    """``org_id`` scopes new sessions to one organisation (used by tests); callers normally set the scope."""
    info = {} if org_id is None else {"org_id": org_id}
    return sessionmaker(engine, expire_on_commit=False, autoflush=False, info=info)


def bypasses_row_security(engine: Engine) -> bool:
    """True when the PostgreSQL role ignores row level security (a superuser or BYPASSRLS)."""
    if engine.dialect.name != "postgresql":
        return False
    with engine.connect() as conn:
        return bool(conn.scalar(text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")))


@contextmanager
def session_scope(factory: sessionmaker[Session]):
    """A session that commits on success and rolls back on error."""
    session = factory()
    try:
        yield session
        session.commit()
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()


@contextmanager
def run_lock(engine: Engine, wait: float = 0.0):
    """Allow one evaluation run at a time, waiting up to ``wait`` seconds; raise RunLockedError if it stays taken.

    PostgreSQL holds a session-level advisory lock on its own connection, so it survives the
    commits made during a run and covers every process using the database. SQLite is only
    protected inside one process.
    """
    busy = f"another evaluation is running on this database (waited {wait:g}s)"
    if engine.dialect.name != "postgresql":
        with _local_locks_guard:
            lock = _local_locks.setdefault(str(engine.url), threading.Lock())
        if not lock.acquire(timeout=wait):
            raise RunLockedError(busy)
        try:
            yield
        finally:
            lock.release()
        return

    params = {"key": RUN_LOCK_KEY}
    # Autocommit: the lock connection must not sit idle in a transaction for the whole run.
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        deadline = time.monotonic() + wait
        while not conn.scalar(text("SELECT pg_try_advisory_lock(:key, hashtext(current_schema()))"), params):
            if time.monotonic() >= deadline:
                raise RunLockedError(busy)
            time.sleep(0.5)
        try:
            yield
        finally:
            try:
                conn.execute(text("SELECT pg_advisory_unlock(:key, hashtext(current_schema()))"), params)
            except Exception as e:  # noqa: BLE001 - closing the connection releases the lock
                log.warning("could not release the run lock err=%s", e)
                conn.invalidate()


def migrate(engine: Engine, revision: str = "head") -> None:
    """Apply the migrations embedded in the package, by default all of them."""
    cfg = AlembicConfig()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    sqlite = engine.dialect.name == "sqlite"
    with engine.connect() as conn:
        if sqlite:
            # Changing a table means rebuilding it in SQLite, and dropping the old copy would delete
            # every row that refers to it. The setting only takes effect outside a transaction.
            conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
            conn.commit()
        try:
            with conn.begin():
                if conn.dialect.name == "postgresql":  # data migrations work across organisations
                    conn.execute(text("SELECT set_config('app.org_id', '*', true)"))
                cfg.attributes["connection"] = conn
                command.upgrade(cfg, revision)
        finally:
            if sqlite:
                conn.exec_driver_sql("PRAGMA foreign_keys=ON")
                conn.commit()
