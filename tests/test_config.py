from pathlib import Path

import pytest

from expirivo.config import ConfigError, load_config, load_dotenv, parse_duration


def test_defaults():
    c = load_config(env={})
    assert (c.host, c.port, c.scheduler_interval, c.tz) == ("127.0.0.1", 8080, 900, "UTC")
    assert c.zone.key == "UTC"


def test_env_overrides_yaml(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("port: 9000\ndatabase_url: postgresql://yaml/db\ntz: UTC\nscheduler_interval: 30m\n")
    c = load_config(str(f), env={"EXPIRIVO_PORT": "7000"})
    assert c.port == 7000  # env wins
    assert c.database_url == "postgresql://yaml/db" and c.scheduler_interval == 1800


def test_addr_form_for_compatibility():
    c = load_config(env={"EXPIRIVO_ADDR": "0.0.0.0:9090"})
    assert (c.host, c.port) == ("0.0.0.0", 9090)  # noqa: S104


@pytest.mark.parametrize(
    "env",
    [
        {"EXPIRIVO_TZ": "Mars/Base"},
        {"EXPIRIVO_SCHEDULER_INTERVAL": "10s"},
        {"EXPIRIVO_SCHEDULER_INTERVAL": "soon"},
        {"EXPIRIVO_TLS_CERT": "cert.pem"},
        {"EXPIRIVO_TRUST_PROXY": "maybe"},
        {"EXPIRIVO_PORT": "http"},
    ],
)
def test_invalid_values_rejected(env):
    with pytest.raises(ConfigError):
        load_config(env=env)


def test_secrets_only_from_env(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("master_key: abc\noidc_client_secret: nope\n")
    c = load_config(
        str(f),
        env={
            "EXPIRIVO_MASTER_KEY": "MK-111",
            "EXPIRIVO_OIDC_CLIENT_SECRET": "OS-222",
            "EXPIRIVO_ENTRA_CLIENT_SECRET": "ES-333",
            "EXPIRIVO_OIDC_AUTO_CREATE": "true",
        },
    )
    assert (c.master_key, c.oidc_client_secret, c.entra_client_secret) == ("MK-111", "OS-222", "ES-333")
    assert c.oidc_auto_create
    assert not any(x in repr(c) for x in ("MK-111", "OS-222", "ES-333"))  # secrets stay out of repr()


def test_example_config_file_loads():
    path = Path(__file__).resolve().parent.parent / "expirivo.example.yaml"
    c = load_config(str(path), env={})
    assert c.oidc_name == "Company SSO" and c.scheduler_interval == 900 and not c.oidc_auto_create


def test_parse_duration():
    assert parse_duration("90s") == 90 and parse_duration("15m") == 900 and parse_duration("2h") == 7200
    for bad in ("", "15", "m", "1d", "-5m"):
        with pytest.raises(ConfigError):
            parse_duration(bad)


def test_dotenv_does_not_override_environment(tmp_path):
    f = tmp_path / ".env"
    f.write_text("# comment\nA=1\nexport B='two words'\nC = \"3\"\nA=ignored\n")
    env = {"C": "from-env"}
    load_dotenv(f, env)
    assert env == {"C": "from-env", "A": "1", "B": "two words"}
    load_dotenv(tmp_path / "missing", env)  # a missing file is fine
