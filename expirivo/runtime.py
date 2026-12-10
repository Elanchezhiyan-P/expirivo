"""Builds the running pieces (database, sources, scheduler, web app) from a Config."""

from __future__ import annotations

import logging
import sys
from dataclasses import dataclass

from fastapi import FastAPI
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from . import secretbox
from .config import Config
from .db import make_engine, make_session_factory, migrate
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


def build(cfg: Config, *, force_sources: bool = False) -> Runtime:
    """Open the database, apply migrations and assemble the scheduler. Refuses to start without a master key."""
    if not cfg.database_url:
        raise ValueError("no database: set EXPIRIVO_DATABASE_URL (for example postgresql://user:pass@host/db)")
    box = Box(secretbox.load_key(cfg.master_key, cfg.master_key_file))
    engine = make_engine(cfg.database_url)
    migrate(engine)
    factory = make_session_factory(engine)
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
