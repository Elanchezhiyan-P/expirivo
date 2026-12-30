import threading
from datetime import UTC, date, datetime, timedelta

import pytest

from expirivo import notify, repo
from expirivo.db import RunLockedError, make_engine, make_session_factory, run_lock
from expirivo.repo import ItemData
from expirivo.scheduler import Scheduler, Summary
from expirivo.secretbox import Box
from expirivo.sources import SourceResult

from .conftest import USING_POSTGRES
from .helpers import LocalServer

BOX = Box(bytes(32))


class Clock:
    def __init__(self):
        self.now = datetime(2026, 6, 15, 9, 0, tzinfo=UTC)

    def __call__(self):
        return self.now


class Fixture:
    def __init__(self, factory, expiry: str):
        self.hook = LocalServer()
        self.clock = Clock()
        with factory() as db:
            repo.create_channel(db, "hook", "webhook", {}, BOX.seal(self.hook.url), True)
            item = repo.create_item(
                db, ItemData(name="cert", type="certificate", expiry_date=date.fromisoformat(expiry))
            )
            db.commit()
            self.item_id = item.id
        self.factory = factory
        self.sched = Scheduler(factory, BOX, clock=self.clock, allow_private=True)

    def run(self) -> Summary:
        return self.sched.run_once()

    @property
    def hits(self) -> int:
        return len(self.hook.requests)


@pytest.fixture
def fx(factory):
    made = []

    def make(expiry="2026-06-20"):
        f = Fixture(factory, expiry)
        made.append(f)
        return f

    yield make
    for f in made:
        f.hook.close()


def test_alert_fires_once_per_threshold(fx):
    f = fx("2026-06-20")  # 5 days left: threshold 7
    assert f.run().sent == 1 and f.hits == 1
    assert f.run().sent == 0 and f.hits == 1  # not resent
    f.clock.now += timedelta(days=4)  # 1 day left
    assert f.run().sent == 1
    f.clock.now += timedelta(days=2)  # expired
    s = f.run()
    assert s.sent == 1 and s.expired == 1
    assert f.run().sent == 0
    with f.factory() as db:
        assert len(repo.list_alerts(db, f.item_id)) == 3  # 7, 1, expired


def test_already_expired_alerts_on_first_evaluation(fx):
    s = fx("2026-06-01").run()
    assert (s.sent, s.expired) == (1, 1)


def test_alert_resets_when_expiry_changes(fx):
    f = fx("2026-06-20")
    f.run()
    with f.factory() as db:
        item = repo.get_item(db, f.item_id)
        repo.update_item(db, item, ItemData(name="cert", type="certificate", expiry_date=date(2026, 6, 23)))
        db.commit()  # 8 days left: threshold 14
    assert f.run().sent == 1 and f.hits == 2


def test_failed_delivery_retries_until_sent(fx):
    f = fx("2026-06-20")
    f.hook.status = 500
    s = f.run()
    assert (s.sent, s.failed) == (0, 1)
    f.hook.status = 200
    assert f.run().sent == 1
    assert f.run().sent == 0
    with f.factory() as db:
        hist = repo.list_alerts(db, f.item_id)
        assert len(hist) == 1 and hist[0].status == "sent" and hist[0].attempts == 2


def test_restart_does_not_resend(fx, factory):
    f = fx("2026-06-20")
    f.run()
    again = Scheduler(factory, BOX, clock=f.clock, allow_private=True)  # a "restarted" process
    assert again.run_once().sent == 0 and f.hits == 1


def test_per_item_threshold_override(fx):
    f = fx("2026-06-20")  # 5 days left
    with f.factory() as db:
        item = repo.get_item(db, f.item_id)
        repo.update_item(
            db, item, ItemData(name="cert", type="certificate", expiry_date=item.expiry_date, thresholds=[2])
        )
        db.commit()
    assert f.run().sent == 0


def test_disabled_channel_is_skipped(fx):
    f = fx("2026-06-20")
    with f.factory() as db:
        ch = repo.list_channels(db)[0]
        repo.update_channel(db, ch, ch.name, ch.config, ch.secret_enc, False)
        db.commit()
    s = f.run()
    assert (s.sent, s.channels) == (0, 0)


def test_default_thresholds_setting(fx):
    f = fx("2026-06-20")  # 5 days left
    with f.factory() as db:
        repo.set_setting(db, "default_thresholds", "3")
        db.commit()
    assert f.run().sent == 0


def test_exit_codes():
    assert Summary(items=5).exit_code == 0
    assert Summary(due7=1).exit_code == 1
    assert Summary(expired=1).exit_code == 1
    assert Summary(expired=1, failed=1).exit_code == 2
    assert Summary(source_errors=1).exit_code == 2


class FakeSource:
    def __init__(self, name="inventory", interval=None, items=None, error=None):
        self.name, self.min_interval = name, interval
        self.items, self.error, self.runs = items or [], error, 0

    def discover(self):
        self.runs += 1
        if self.error:
            raise self.error
        return SourceResult(items=self.items)


def test_sources_are_synced_before_evaluation(fx):
    f = fx("2030-01-01")
    src = FakeSource(
        items=[ItemData(name="from inventory", type="api_key", expiry_date=date(2026, 6, 18), external_id="x")]
    )
    f.sched.sources = [src]
    s = f.run()
    assert (s.items, s.due7, s.sent) == (2, 1, 1) and s.exit_code == 1


def test_failing_source_keeps_items_and_counts_error(fx):
    f = fx("2030-01-01")
    src = FakeSource(items=[ItemData(name="n", type="api_key", expiry_date=date(2030, 2, 1), external_id="x")])
    f.sched.sources = [src]
    f.run()
    src.error, src.items = ValueError("file is invalid"), []
    s = f.run()
    assert (s.source_errors, s.items, s.exit_code) == (1, 2, 2)


def test_throttled_sources_run_at_most_once_per_interval(fx):
    f = fx("2030-01-01")
    src = FakeSource("tls-probe", interval=3600.0)
    f.sched.sources = [src]
    f.run()
    f.run()
    assert src.runs == 1
    f.clock.now += timedelta(minutes=61)
    f.run()
    assert src.runs == 2
    f.sched.force_sources = True  # check mode ignores throttling
    f.run()
    assert src.runs == 3


def test_refresh_by_name(fx):
    f = fx("2030-01-01")
    src = FakeSource("tls-probe")
    f.sched.sources = [src]
    f.sched.refresh_by_name("tls-probe")
    assert src.runs == 1
    with pytest.raises(LookupError):
        f.sched.refresh_by_name("nope")


def test_message_text(fx):
    from expirivo.engine import Result, Status
    from expirivo.scheduler import build_message

    f = fx("2026-06-20")
    with f.factory() as db:
        item = repo.get_item(db, f.item_id)
        m = build_message(item, Result(Status.DUE7, 5, 7), "https://x.example")
        assert "expires in 5 day(s)" in m.subject and "https://x.example/items/" in m.body
        m = build_message(item, Result(Status.EXPIRED, -3, 0), "")
        assert "expired 3 day(s) ago" in m.subject and m.expired and m.link == ""


def test_run_lock_excludes_a_second_runner(fx, engine):
    f = fx("2026-06-20")
    with run_lock(engine):
        with pytest.raises(RunLockedError):
            f.run()
        f.sched._tick()  # a busy tick is skipped, not an error
    assert f.hits == 0
    assert f.run().sent == 1  # released afterwards


@pytest.mark.skipif(not USING_POSTGRES, reason="cross-process locking needs PostgreSQL")
def test_overlapping_schedulers_send_one_alert(fx, db_url, monkeypatch):
    f = fx("2026-06-20")
    sending, release, sent = threading.Event(), threading.Event(), []

    class Blocking:
        def send(self, msg):
            sent.append(msg.item_id)
            sending.set()
            assert release.wait(timeout=10)

    monkeypatch.setattr(notify, "build", lambda *args, **kwargs: Blocking())
    url, schema = db_url
    other_engine = make_engine(url, schema=schema)  # its own pool, like a second process
    other = Scheduler(make_session_factory(other_engine), BOX, clock=f.clock, allow_private=True)
    first = threading.Thread(target=f.run)
    first.start()
    try:
        assert sending.wait(timeout=10)
        with pytest.raises(RunLockedError):
            other.run_once()
    finally:
        release.set()
        first.join(timeout=10)
    try:
        assert other.run_once().sent == 0
    finally:
        other_engine.dispose()
    assert sent == [f.item_id]
