"""Configuration from an optional YAML file and environment variables (env wins)."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

_DURATION = re.compile(r"^(\d+)([smh])$")


class ConfigError(ValueError):
    """Raised for invalid configuration."""


def parse_duration(value: str) -> int:
    """Parse "90s", "15m" or "2h" into seconds."""
    m = _DURATION.match(value.strip())
    if not m:
        raise ConfigError(f"invalid duration {value!r}: use a number and s, m or h, for example 15m")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600}[m.group(2)]


def _bool(name: str, value: str) -> bool:
    v = value.strip().lower()
    if v in {"1", "true", "yes", "on"}:
        return True
    if v in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name}: expected true or false")


def load_dotenv(path: str | Path = ".env", env: dict[str, str] | None = None) -> None:
    """Load KEY=VALUE lines from a .env file without overriding the environment."""
    target = os.environ if env is None else env
    p = Path(path)
    if not p.is_file():
        return
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key, val = key.strip().removeprefix("export ").strip(), val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
            val = val[1:-1]
        target.setdefault(key, val)


@dataclass
class Config:
    database_url: str = ""
    host: str = "127.0.0.1"
    port: int = 8000
    tz: str = "UTC"
    scheduler_interval: int = 900
    log_level: str = "INFO"
    log_format: str = "text"
    trust_proxy: bool = False
    allow_private_targets: bool = False
    demo: bool = False  # offer read-only guest access with sample data
    base_url: str = ""
    inventory_file: str = ""
    tls_cert: str = ""
    tls_key: str = ""
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_name: str = ""
    oidc_auto_create: bool = False
    entra_tenant_id: str = ""
    entra_client_id: str = ""
    # Secrets come only from the environment, never from the YAML file.
    master_key: str = field(default="", repr=False)
    master_key_file: str = ""
    master_key_old: str = field(default="", repr=False)
    oidc_client_secret: str = field(default="", repr=False)
    entra_client_secret: str = field(default="", repr=False)
    session_ttl: int = 86400

    @property
    def zone(self) -> ZoneInfo:
        try:
            return ZoneInfo(self.tz)
        except ZoneInfoNotFoundError as e:
            raise ConfigError(f"timezone {self.tz!r} is not known") from e

    def validate(self) -> None:
        _ = self.zone
        if self.scheduler_interval < 60:
            raise ConfigError("scheduler interval must be at least 1m")
        if bool(self.tls_cert) != bool(self.tls_key):
            raise ConfigError("EXPIRIVO_TLS_CERT and EXPIRIVO_TLS_KEY must be set together")
        self.base_url = self.base_url.rstrip("/")


_YAML_KEYS = {
    "database_url",
    "host",
    "port",
    "tz",
    "log_level",
    "log_format",
    "trust_proxy",
    "allow_private_targets",
    "demo",
    "base_url",
    "inventory_file",
    "tls_cert",
    "tls_key",
    "oidc_issuer",
    "oidc_client_id",
    "oidc_name",
    "oidc_auto_create",
    "entra_tenant_id",
    "entra_client_id",
}

_ENV_STR = {
    "EXPIRIVO_DATABASE_URL": "database_url",
    "EXPIRIVO_HOST": "host",
    "EXPIRIVO_TZ": "tz",
    "EXPIRIVO_LOG_LEVEL": "log_level",
    "EXPIRIVO_LOG_FORMAT": "log_format",
    "EXPIRIVO_BASE_URL": "base_url",
    "EXPIRIVO_INVENTORY": "inventory_file",
    "EXPIRIVO_TLS_CERT": "tls_cert",
    "EXPIRIVO_TLS_KEY": "tls_key",
    "EXPIRIVO_OIDC_ISSUER": "oidc_issuer",
    "EXPIRIVO_OIDC_CLIENT_ID": "oidc_client_id",
    "EXPIRIVO_OIDC_NAME": "oidc_name",
    "EXPIRIVO_ENTRA_TENANT_ID": "entra_tenant_id",
    "EXPIRIVO_ENTRA_CLIENT_ID": "entra_client_id",
    # secrets (environment only)
    "EXPIRIVO_MASTER_KEY": "master_key",
    "EXPIRIVO_MASTER_KEY_FILE": "master_key_file",
    "EXPIRIVO_MASTER_KEY_OLD": "master_key_old",
    "EXPIRIVO_OIDC_CLIENT_SECRET": "oidc_client_secret",
    "EXPIRIVO_ENTRA_CLIENT_SECRET": "entra_client_secret",
}

_ENV_BOOL = {
    "EXPIRIVO_TRUST_PROXY": "trust_proxy",
    "EXPIRIVO_ALLOW_PRIVATE_TARGETS": "allow_private_targets",
    "EXPIRIVO_OIDC_AUTO_CREATE": "oidc_auto_create",
    "EXPIRIVO_DEMO": "demo",
}


def load_config(path: str | None = None, env: Mapping[str, str] | None = None) -> Config:
    """Defaults, then the YAML file (path or EXPIRIVO_CONFIG), then environment variables."""
    e: Mapping[str, str] = os.environ if env is None else env
    cfg = Config()
    path = path or e.get("EXPIRIVO_CONFIG") or None
    if path:
        try:
            data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as err:
            raise ConfigError(f"config file: {err}") from err
        if not isinstance(data, dict):
            raise ConfigError("config file must be a mapping")
        for key, val in data.items():
            if key == "scheduler_interval":
                cfg.scheduler_interval = parse_duration(str(val))
            elif key in _YAML_KEYS:
                setattr(cfg, key, val)
    for name, attr in _ENV_STR.items():
        if e.get(name):
            setattr(cfg, attr, e[name])
    for name, attr in _ENV_BOOL.items():
        if e.get(name):
            setattr(cfg, attr, _bool(name, e[name]))
    if e.get("EXPIRIVO_PORT"):
        try:
            cfg.port = int(e["EXPIRIVO_PORT"])
        except ValueError as err:
            raise ConfigError("EXPIRIVO_PORT must be a number") from err
    if e.get("EXPIRIVO_ADDR"):  # host:port form, kept for parity with older versions
        host, _, port = e["EXPIRIVO_ADDR"].rpartition(":")
        cfg.host = host or cfg.host
        cfg.port = int(port)
    if e.get("EXPIRIVO_SCHEDULER_INTERVAL"):
        cfg.scheduler_interval = parse_duration(e["EXPIRIVO_SCHEDULER_INTERVAL"])
    cfg.validate()
    return cfg
