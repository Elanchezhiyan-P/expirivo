"""Command line entry point: serve, check, genkey, rotate-key, create-org, healthcheck and version."""

from __future__ import annotations

import sys

from sqlalchemy import select

from . import __version__, repo, secretbox, tenancy
from . import constants as c
from .config import Config, ConfigError, load_config, load_dotenv
from .db import RunLockedError, make_engine, make_session_factory, migrate
from .models import Channel, User
from .runtime import build, setup_logging

CHECK_LOCK_WAIT = 60.0  # seconds "check" waits for a running evaluation before giving up

USAGE = """Usage: expirivo <command> [--config FILE]

Commands:
  serve        Run the web UI and the in-process scheduler
  check        Refresh sources, evaluate all items once, send due alerts, exit
               (0 ok, 1 an item is expired or due within 7 days, 2 error)
  genkey       Print a new random master key (base64)
  rotate-key   Re-encrypt stored secrets: EXPIRIVO_MASTER_KEY_OLD -> EXPIRIVO_MASTER_KEY
  create-org   Add an organisation: create-org "NAME" --admin USERNAME
  healthcheck  Probe /healthz on the local server (for container health checks)
  version      Print the version

Configuration is read from environment variables, a .env file and an optional YAML
file (--config or EXPIRIVO_CONFIG). Environment variables win. See README.md.
"""


def _config(args: list[str]) -> Config:
    path = None
    if "--config" in args:
        i = args.index("--config")
        if i + 1 >= len(args):
            raise ConfigError("--config needs a file name")
        path = args[i + 1]
    return load_config(path)


def _serve(args: list[str]) -> int:
    import uvicorn

    cfg = _config(args)
    setup_logging(cfg)
    rt = build(cfg, allow_pending_key=True)
    rt.scheduler.start()
    try:
        uvicorn.run(
            rt.app(),
            host=cfg.host,
            port=cfg.port,
            ssl_certfile=cfg.tls_cert or None,
            ssl_keyfile=cfg.tls_key or None,
            proxy_headers=cfg.trust_proxy,
            forwarded_allow_ips="*" if cfg.trust_proxy else None,
            log_level=cfg.log_level.lower(),
        )
    finally:
        rt.scheduler.stop()
    return 0


def _check(args: list[str]) -> int:
    cfg = _config(args)
    setup_logging(cfg)
    s = build(cfg, force_sources=True).scheduler.run_once(lock_wait=CHECK_LOCK_WAIT)
    print(
        f"items={s.items} expired={s.expired} due_within_7_days={s.due7} alerts_sent={s.sent} "
        f"delivery_failures={s.failed} source_errors={s.source_errors} channels={s.channels}"
    )
    if s.channels == 0 and s.items > 0:
        print("warning: no enabled notification channel, nothing can be sent")
    return s.exit_code


def _rotate(args: list[str]) -> int:
    cfg = _config(args)
    if not cfg.master_key_old:
        raise ValueError("set EXPIRIVO_MASTER_KEY_OLD to the previous key")
    old_box = secretbox.Box(secretbox.decode_key(cfg.master_key_old))
    new_box = secretbox.Box(secretbox.load_key(cfg.master_key, cfg.master_key_file))
    if not cfg.database_url:
        raise ValueError("no database: set EXPIRIVO_DATABASE_URL")
    engine = make_engine(cfg.database_url)
    migrate(engine)
    with make_session_factory(engine)() as db:
        tenancy.set_scope(db, tenancy.SYSTEM)  # one key protects every organisation
        channels = [ch for ch in db.scalars(select(Channel)) if ch.secret_enc]
        users = [u for u in db.scalars(select(User)) if u.totp_secret_enc]
        feeds = repo.settings_everywhere(db, c.SETTING_FEED_TOKEN)
        # Decrypt everything first so a wrong old key changes nothing.
        channel_plain = [old_box.open(ch.secret_enc) for ch in channels]
        totp_plain = [old_box.open(u.totp_secret_enc) for u in users]
        feed_plain = [old_box.open(row.value) for row in feeds]
        for ch, text in zip(channels, channel_plain, strict=True):
            ch.secret_enc = new_box.seal(text)
        for u, text in zip(users, totp_plain, strict=True):
            u.totp_secret_enc = new_box.seal(text)
        for row, text in zip(feeds, feed_plain, strict=True):
            row.value = new_box.seal(text)
        db.commit()
    print(
        f"re-encrypted {len(channels)} channel(s), {len(users)} two-factor secret(s) and "
        f"{len(feeds)} calendar link(s). Remove EXPIRIVO_MASTER_KEY_OLD and start serve with the new key."
    )
    return 0


def _create_org(args: list[str]) -> int:
    """Add an organisation and make an existing account its administrator."""
    cfg = _config(args)
    if "--config" in args:
        i = args.index("--config")
        args = args[:i] + args[i + 2 :]
    if len(args) != 3 or args[1] != "--admin" or not args[0].strip():
        raise ValueError('usage: expirivo create-org "NAME" --admin USERNAME')
    if not cfg.database_url:
        raise ValueError("no database: set EXPIRIVO_DATABASE_URL")
    engine = make_engine(cfg.database_url)
    migrate(engine)
    with make_session_factory(engine)() as db:
        user = repo.get_user_by_username(db, args[2])
        if user is None:
            raise ValueError(f"no account named {args[2]!r}")
        org = repo.create_organisation(db, args[0].strip())
        repo.add_member(db, org.id, user, c.ROLE_ADMIN)
        db.commit()
        print(f"created organisation {org.id} ({org.name}) with administrator {user.username}")
    return 0


def _healthcheck(args: list[str]) -> int:
    import httpx

    cfg = _config(args)
    host = "127.0.0.1" if cfg.host in ("", "0.0.0.0", "::") else cfg.host  # noqa: S104
    scheme = "https" if cfg.tls_cert else "http"
    # Loopback probe of our own listener; a certificate name may differ.
    r = httpx.get(f"{scheme}://{host}:{cfg.port}/healthz", timeout=3, verify=not cfg.tls_cert)
    if r.status_code != 200:
        raise ValueError(f"healthz returned {r.status_code}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print(USAGE, file=sys.stderr, end="")
        return 2
    cmd, rest = args[0], args[1:]
    if cmd in ("help", "--help", "-h"):
        print(USAGE, end="")
        return 0
    if cmd in ("version", "--version", "-v"):
        print("expirivo", __version__)
        return 0
    if cmd == "genkey":
        print(secretbox.generate_key())
        return 0
    handlers = {
        "serve": _serve,
        "check": _check,
        "rotate-key": _rotate,
        "create-org": _create_org,
        "healthcheck": _healthcheck,
    }
    if cmd not in handlers:
        print(f"unknown command {cmd!r}\n\n{USAGE}", file=sys.stderr, end="")
        return 2
    load_dotenv()
    try:
        return handlers[cmd](rest)
    except KeyboardInterrupt:
        return 0
    except (ConfigError, secretbox.SecretError, RunLockedError, ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001 - last resort for a CLI: report instead of a traceback
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
