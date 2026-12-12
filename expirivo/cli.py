"""Command line entry point: serve, check, genkey, rotate-key, healthcheck and version."""

from __future__ import annotations

import sys

from . import __version__, repo, secretbox
from .config import Config, ConfigError, load_config, load_dotenv
from .db import make_engine, make_session_factory, migrate
from .runtime import build, setup_logging

USAGE = """Usage: expirivo <command> [--config FILE]

Commands:
  serve        Run the web UI and the in-process scheduler
  check        Refresh sources, evaluate all items once, send due alerts, exit
               (0 ok, 1 an item is expired or due within 7 days, 2 error)
  genkey       Print a new random master key (base64)
  rotate-key   Re-encrypt stored secrets: EXPIRIVO_MASTER_KEY_OLD -> EXPIRIVO_MASTER_KEY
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
    s = build(cfg, force_sources=True).scheduler.run_once()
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
        channels = [ch for ch in repo.list_channels(db) if ch.secret_enc]
        # Decrypt everything first so a wrong old key changes nothing.
        plain = [old_box.open(ch.secret_enc) for ch in channels]
        for ch, text in zip(channels, plain, strict=True):
            ch.secret_enc = new_box.seal(text)
        db.commit()
    print(f"re-encrypted {len(channels)} channel(s). Remove EXPIRIVO_MASTER_KEY_OLD and start serve with the new key.")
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
    handlers = {"serve": _serve, "check": _check, "rotate-key": _rotate, "healthcheck": _healthcheck}
    if cmd not in handlers:
        print(f"unknown command {cmd!r}\n\n{USAGE}", file=sys.stderr, end="")
        return 2
    load_dotenv()
    try:
        return handlers[cmd](rest)
    except KeyboardInterrupt:
        return 0
    except (ConfigError, secretbox.SecretError, ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001 - last resort for a CLI: report instead of a traceback
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
