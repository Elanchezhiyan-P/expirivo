"""Builds the running pieces (database, sources, scheduler, web app) from a Config."""

from __future__ import annotations

import logging
import sys
from dataclasses import dataclass

from fastapi import FastAPI
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from . import repo, secretbox
from .config import Config
from .db import bypasses_row_security, make_engine, make_session_factory, migrate
from .scheduler import Scheduler
from .secretbox import Box
from .sources import Source
from .sources.entra import EntraSource
from .sources.inventory import InventorySource
from .sources.rdap import RdapSource
from .sources.tlsprobe import TlsProbeSource


@dataclass
class Runtime:
    cfg: Config
    engine: Engine
    factory: sessionmaker[Session]
    box: Box
    scheduler: Scheduler

    def app(self) -> FastAPI:
        from .web.app import create_app

        return create_app(self.cfg, self.factory, self.box, scheduler=self.scheduler)


def setup_logging(cfg: Config) -> None:
    fmt = (
        '{"time":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}'
        if cfg.log_format == "json"
        else "%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    logging.basicConfig(level=cfg.log_level.upper(), format=fmt, stream=sys.stderr, force=True)


def build_sources(cfg: Config, factory: sessionmaker[Session]) -> list[Source]:
    sources: list[Source] = []
    if cfg.inventory_file:
        sources.append(InventorySource(cfg.inventory_file))
    sources.append(TlsProbeSource(factory, cfg.allow_private_targets))
    sources.append(RdapSource(factory, cfg.allow_private_targets))
    if cfg.entra_tenant_id:
        entra = EntraSource(cfg.entra_tenant_id, cfg.entra_client_id, cfg.entra_client_secret)
        entra.validate()
        sources.append(entra)
    return sources


def build(cfg: Config, *, force_sources: bool = False, allow_pending_key: bool = False) -> Runtime:
    """Open the database, apply migrations and assemble the scheduler.

    Refuses to start without a master key, except on a first run (no users yet) when
    ``allow_pending_key`` is set: the first-run setup page then creates the key.
    """
    if not cfg.database_url:
        raise ValueError("no database: set EXPIRIVO_DATABASE_URL (for example postgresql://user:pass@host/db)")
    key = secretbox.find_key(cfg.master_key, cfg.master_key_file)
    if key is None and not allow_pending_key:
        secretbox.load_key(cfg.master_key, cfg.master_key_file)  # raises the "no master key" message
    box = Box(key, reload=lambda: secretbox.find_key(cfg.master_key, cfg.master_key_file))
    engine = make_engine(cfg.database_url)
    migrate(engine)
    if bypasses_row_security(engine):
        logging.getLogger("expirivo.db").warning(
            "the database role bypasses row level security; use an ordinary role to keep organisations apart"
        )
    factory = make_session_factory(engine)
    if not box.ready:
        with factory() as db:
            if repo.count_users(db) > 0:
                raise secretbox.SecretError(
                    f"master key not found at {secretbox.key_path(cfg.master_key_file)} but this installation "
                    "already has users, so saved secrets cannot be decrypted. Restore the key, or set "
                    "EXPIRIVO_MASTER_KEY or EXPIRIVO_MASTER_KEY_FILE."
                )
    scheduler = Scheduler(
        factory,
        box,
        zone=cfg.zone,
        allow_private=cfg.allow_private_targets,
        base_url=cfg.base_url,
        sources=build_sources(cfg, factory),
        interval=cfg.scheduler_interval,
        force_sources=force_sources,
    )
    return Runtime(cfg, engine, factory, box, scheduler)
