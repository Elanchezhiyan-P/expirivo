"""Shared fixtures.

Tests run against PostgreSQL when EXPIRIVO_TEST_DATABASE_URL is set (each test
gets its own throwaway schema, dropped afterwards). Without it they fall back to
a temporary SQLite file so the suite still runs; CI and release checks must run
against PostgreSQL.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import text

from expirivo.config import load_dotenv
from expirivo.db import make_engine, make_session_factory, migrate, normalise_url

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

TEST_URL = os.environ.get("EXPIRIVO_TEST_DATABASE_URL", "")
USING_POSTGRES = normalise_url(TEST_URL).startswith("postgresql")


@pytest.fixture
def db_url(tmp_path):
    """A fresh, migrated database: a throwaway PostgreSQL schema, or a temp SQLite file."""
    if USING_POSTGRES:
        schema = "t_" + uuid.uuid4().hex[:12]
        admin = make_engine(TEST_URL)
        with admin.begin() as conn:
            conn.execute(text(f'CREATE SCHEMA "{schema}"'))
        engine = make_engine(TEST_URL, schema=schema)
        migrate(engine)
        engine.dispose()
        yield TEST_URL, schema
        with admin.begin() as conn:
            conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin.dispose()
    else:
        path = tmp_path / "test.db"
        engine = make_engine(f"sqlite:///{path}")
        migrate(engine)
        engine.dispose()
        yield f"sqlite:///{path}", None


@pytest.fixture
def engine(db_url):
    url, schema = db_url
    eng = make_engine(url, schema=schema)
    yield eng
    eng.dispose()


@pytest.fixture
def factory(engine):
    return make_session_factory(engine, org_id=1)  # the organisation the migration creates


@pytest.fixture
def db(factory):
    session = factory()
    yield session
    session.rollback()
    session.close()


FIXED_NOW = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)
