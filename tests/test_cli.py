from datetime import UTC, datetime, timedelta

import pytest

from expirivo import cli, repo, secretbox
from expirivo import constants as c
from expirivo.db import run_lock
from expirivo.repo import ItemData


@pytest.fixture
def env(db_url, monkeypatch, tmp_path):
    url, schema = db_url
    if schema:  # PostgreSQL: run inside the test's throwaway schema
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}options=-csearch_path%3D{schema}"
    key = secretbox.generate_key()
    for k in ("EXPIRIVO_INVENTORY", "EXPIRIVO_CONFIG", "EXPIRIVO_MASTER_KEY_FILE", "EXPIRIVO_MASTER_KEY_OLD"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("EXPIRIVO_DATABASE_URL", url)
    monkeypatch.setenv("EXPIRIVO_MASTER_KEY", key)
    monkeypatch.chdir(tmp_path)  # no stray .env is picked up
    return key


def seed(factory, expiry):
    with factory() as db:
        repo.create_item(db, ItemData(name="i", type="api_key", expiry_date=expiry))
        db.commit()


def test_check_exit_codes(env, factory, capsys):
    today = datetime.now(UTC).date()
    assert cli.main(["check"]) == 0  # empty database is healthy
    seed(factory, today + timedelta(days=365))
    assert cli.main(["check"]) == 0
    assert "items=1" in capsys.readouterr().out
    seed(factory, today - timedelta(days=10))
    assert cli.main(["check"]) == 1
    out = capsys.readouterr().out
    assert "expired=1" in out and "no enabled notification channel" in out


def test_check_gives_up_while_another_run_holds_the_lock(env, engine, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CHECK_LOCK_WAIT", 0.0)
    with run_lock(engine):
        assert cli.main(["check"]) == 2
    assert "another evaluation is running" in capsys.readouterr().err
    assert cli.main(["check"]) == 0


def test_check_needs_key_and_database(env, monkeypatch, capsys):
    monkeypatch.delenv("EXPIRIVO_MASTER_KEY")
    assert cli.main(["check"]) == 2
    assert "no master key" in capsys.readouterr().err
    monkeypatch.setenv("EXPIRIVO_MASTER_KEY", env)
    monkeypatch.delenv("EXPIRIVO_DATABASE_URL")
    assert cli.main(["check"]) == 2
    assert "no database" in capsys.readouterr().err


def test_check_with_inventory(env, monkeypatch, tmp_path, capsys):
    today = datetime.now(UTC).date()
    inv = tmp_path / "inv.yaml"
    inv.write_text(f"items:\n  - id: a\n    name: A\n    type: license\n    expires: {today + timedelta(days=3)}\n")
    monkeypatch.setenv("EXPIRIVO_INVENTORY", str(inv))
    assert cli.main(["check"]) == 1
    assert "due_within_7_days=1" in capsys.readouterr().out
    inv.write_text("items:\n  - id: a\n")  # broken: reported, existing items kept
    assert cli.main(["check"]) == 2
    out = capsys.readouterr().out
    assert "source_errors=1" in out and "items=1" in out


def test_genkey_version_and_rotate_key(env, factory, monkeypatch, capsys):
    assert cli.main(["genkey"]) == 0
    assert len(secretbox.decode_key(capsys.readouterr().out.strip())) == 32
    assert cli.main(["version"]) == 0 and "expirivo" in capsys.readouterr().out

    old_box = secretbox.Box(secretbox.decode_key(env))
    with factory() as db:
        repo.create_channel(db, "hook", "webhook", {}, old_box.seal("https://hooks.example.com/x"), True)
        db.commit()
    new_key = secretbox.generate_key()
    monkeypatch.setenv("EXPIRIVO_MASTER_KEY", new_key)
    monkeypatch.setenv("EXPIRIVO_MASTER_KEY_OLD", secretbox.generate_key())  # wrong old key must change nothing
    assert cli.main(["rotate-key"]) == 2
    with factory() as db:
        assert old_box.open(repo.get_channel(db, 1).secret_enc) == "https://hooks.example.com/x"
    monkeypatch.setenv("EXPIRIVO_MASTER_KEY_OLD", env)
    assert cli.main(["rotate-key"]) == 0
    with factory() as db:
        sealed = repo.get_channel(db, 1).secret_enc
    assert secretbox.Box(secretbox.decode_key(new_key)).open(sealed) == "https://hooks.example.com/x"
    with pytest.raises(secretbox.SecretError):
        old_box.open(sealed)


def test_serve_build_without_key_on_first_run_only(env, monkeypatch, factory, tmp_path):
    from expirivo import runtime
    from expirivo.config import load_config

    monkeypatch.delenv("EXPIRIVO_MASTER_KEY")
    cfg = load_config()
    with pytest.raises(secretbox.SecretError, match="no master key"):
        runtime.build(cfg)
    rt = runtime.build(cfg, allow_pending_key=True)  # first run: no users yet
    assert not rt.box.ready
    with factory() as db:
        repo.create_first_admin(db, "admin", "", "hash")
        db.commit()
    with pytest.raises(secretbox.SecretError, match="already has users"):
        runtime.build(cfg, allow_pending_key=True)


def test_rotate_key_covers_two_factor_and_calendar_link(env, factory, monkeypatch):
    old_box = secretbox.Box(secretbox.decode_key(env))
    with factory() as db:
        user = repo.create_first_admin(db, "admin", "", "hash")
        repo.set_totp(db, user, old_box.seal("totp-secret"), True)
        repo.set_setting(db, c.SETTING_FEED_TOKEN, old_box.seal("feed-token"))
        db.commit()
    new_key = secretbox.generate_key()
    monkeypatch.setenv("EXPIRIVO_MASTER_KEY", new_key)
    monkeypatch.setenv("EXPIRIVO_MASTER_KEY_OLD", env)
    assert cli.main(["rotate-key"]) == 0
    new_box = secretbox.Box(secretbox.decode_key(new_key))
    with factory() as db:
        assert new_box.open(repo.get_user_by_username(db, "admin").totp_secret_enc) == "totp-secret"
        assert new_box.open(repo.get_setting(db, c.SETTING_FEED_TOKEN)) == "feed-token"
