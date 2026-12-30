"""Evaluates items and sends due alerts. ``run_once`` is shared by ``serve`` and ``check``."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, fields
from datetime import UTC, date, datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy.orm import Session, sessionmaker

from . import constants as c
from . import notify, repo, tenancy
from .db import RunLockedError, run_lock
from .engine import Result, Status, effective_thresholds, evaluate
from .models import Item
from .secretbox import Box
from .sources import Source

log = logging.getLogger("expirivo.scheduler")

SETTING_DEFAULT_THRESHOLDS = "default_thresholds"
SETTING_DIGEST_ENABLED = "digest_enabled"  # "1" when the weekly digest is on
SETTING_DIGEST_DAY = "digest_day"  # 0 = Monday ... 6 = Sunday
SETTING_OWNER_EMAILS = "owner_emails"  # "0" turns off direct emails to item owners; on otherwise
SETTING_DIGEST_LAST = "digest_last"  # ISO date of the last digest that was delivered
DIGEST_WINDOW_DAYS = 30


@dataclass
class Summary:
    items: int = 0
    expired: int = 0
    due7: int = 0
    sent: int = 0
    failed: int = 0
    channels: int = 0
    source_errors: int = 0

    @property
    def exit_code(self) -> int:
        """0 nothing needs attention, 1 an item is expired or due within 7 days, 2 an operational problem."""
        if self.failed or self.source_errors:
            return 2
        if self.expired or self.due7:
            return 1
        return 0


def default_thresholds(db: Session) -> list[int]:
    try:
        parsed = c.parse_thresholds(repo.get_setting(db, SETTING_DEFAULT_THRESHOLDS))
    except c.ThresholdError:
        return list(c.DEFAULT_THRESHOLDS)
    return parsed or list(c.DEFAULT_THRESHOLDS)


def build_message(item: Item, res: Result, base_url: str) -> notify.Message:
    days = res.days
    if days < 0:
        subject = f"[Expirivo] {item.name} expired {-days} day(s) ago"
        when = f"EXPIRED {-days} day(s) ago"
    elif days == 0:
        subject, when = f"[Expirivo] {item.name} expires today", "expires today"
    else:
        subject, when = f"[Expirivo] {item.name} expires in {days} day(s)", f"expires in {days} day(s)"
    link = f"{base_url}/items/{item.id}" if base_url else ""
    body = (
        f"{item.name} ({c.type_label(item.type)}) {when} on {item.expiry_date.isoformat()}.\n"
        f"Owner: {item.owner or '-'}\n"
    )
    if item.renewal_link:
        body += f"Renewal: {item.renewal_link}\n"
    if link:
        body += f"Details: {link}\n"
    return notify.Message(
        subject=subject,
        body=body,
        item_id=item.id,
        item_name=item.name,
        item_type=item.type,
        owner=item.owner,
        expiry_date=item.expiry_date.isoformat(),
        days_left=days,
        threshold=res.threshold or 0,
        expired=days < 0,
        link=link,
    )


def channel_owners(config: dict | None) -> set[str]:
    """Owner names a channel is limited to, lower-cased. An empty set means the channel gets every item."""
    raw = (config or {}).get("owners") or ""
    return {o.strip().lower() for o in raw.split(",") if o.strip()}


def build_digest(items: list[Item], today: date, base_url: str) -> notify.Message | None:
    """One summary message for the items that are expired or expire within DIGEST_WINDOW_DAYS, soonest first."""
    due = [i for i in items if (i.expiry_date - today).days <= DIGEST_WINDOW_DAYS]
    if not due:
        return None
    due.sort(key=lambda i: (i.expiry_date, i.id))
    lines = []
    for i in due:
        days = (i.expiry_date - today).days
        when = f"expired {-days} day(s) ago" if days < 0 else "expires today" if days == 0 else f"in {days} day(s)"
        lines.append(
            f"- {i.name} ({c.type_label(i.type)}), owner {i.owner or '-'}: {when}, {i.expiry_date.isoformat()}"
        )
    body = "\n".join(lines)
    if base_url:
        body += f"\n\nAll items: {base_url}/items"
    return notify.Message(
        subject=f"[Expirivo] Weekly digest: {len(due)} item(s) need attention", body=body, event="digest", link=base_url
    )


class Scheduler:
    def __init__(
        self,
        factory: sessionmaker[Session],
        box: Box,
        *,
        zone: ZoneInfo | None = None,
        clock: Callable[[], datetime] | None = None,
        allow_private: bool = False,
        base_url: str = "",
        sources: list[Source] | None = None,
        interval: float = 900.0,
        force_sources: bool = False,
    ) -> None:
        self.factory, self.box = factory, box
        self.zone = zone or ZoneInfo("UTC")
        self.clock = clock or (lambda: datetime.now(UTC))
        self.allow_private, self.base_url = allow_private, base_url
        self.sources = sources or []
        self.interval, self.force_sources = interval, force_sources
        self._last_run: dict[tuple[str, int], float] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._source_lock = threading.Lock()
        self.last_run_at: datetime | None = None
        self.last_summary: Summary | None = None
        self.org_summaries: dict[int, Summary] = {}  # what each organisation may see of the last run

    def _session(self, org_id: int) -> Session:
        db = self.factory()
        tenancy.set_scope(db, org_id)
        return db

    def _organisations(self) -> tuple[list[int], int]:
        """Every organisation, and the one that owns the server-level sources."""
        with self.factory() as db:
            return repo.list_organisation_ids(db), repo.default_org_id(db)

    def _sources_for(self, org_id: int, default: int) -> list[Source]:
        """TLS and domain targets belong to each organisation; other sources are server configuration."""
        return [src for src in self.sources if getattr(src, "per_org", False) or org_id == default]

    # -- sources ----------------------------------------------------------

    def _due(self, src: Source, org_id: int) -> bool:
        if src.min_interval is None:
            return True
        last = self._last_run.get((src.name, org_id))
        return last is None or self.clock().timestamp() - last >= src.min_interval

    def refresh_one(self, src: Source, org_id: int) -> None:
        per_org = getattr(src, "per_org", False)  # reads its targets from the organisation's own rows
        result = src.discover(lambda: self._session(org_id)) if per_org else src.discover()
        with self._session(org_id) as db:
            sr = repo.sync_source(db, src.name, result.items, result.keep)
            db.commit()
        self._last_run[src.name, org_id] = self.clock().timestamp()
        log.info(
            "source synced org=%d source=%s added=%d updated=%d removed=%d",
            org_id,
            src.name,
            sr.added,
            sr.updated,
            sr.removed,
        )

    def refresh(self, org_id: int, default: int, force: bool = False) -> int:
        """Run every source that is due; return how many failed. A failed source keeps its old items."""
        errors = 0
        with self._source_lock:
            for src in self._sources_for(org_id, default):
                if not force and not self._due(src, org_id):
                    continue
                try:
                    self.refresh_one(src, org_id)
                except Exception as e:  # noqa: BLE001 - one source must not stop the others
                    errors += 1
                    log.error("source failed org=%d source=%s err=%s", org_id, src.name, e)
        return errors

    def refresh_by_name(self, name: str, org_id: int | None = None) -> None:
        _, default = self._organisations()
        org_id = default if org_id is None else org_id
        for src in self._sources_for(org_id, default):
            if src.name == name:
                with self._source_lock:
                    self.refresh_one(src, org_id)
                return
        raise LookupError(f"source {name!r} is not configured")

    # -- evaluation -------------------------------------------------------

    def run_once(self, lock_wait: float = 0.0) -> Summary:
        """Evaluate everything once. Raises RunLockedError if another runner holds the database."""
        with run_lock(self.factory.kw["bind"], lock_wait):
            return self._evaluate()

    def _evaluate(self) -> Summary:
        total = Summary()
        orgs, default = self._organisations()
        for org_id in orgs:
            try:
                s = self._evaluate_org(org_id, default)
            except Exception:  # one organisation must not stop the others
                log.exception("evaluation failed org=%d", org_id)
                total.failed += 1
                continue
            self.org_summaries[org_id] = s
            for f in fields(Summary):
                setattr(total, f.name, getattr(total, f.name) + getattr(s, f.name))
        self.last_run_at, self.last_summary = self.clock(), total
        return total

    def _evaluate_org(self, org_id: int, default: int) -> Summary:
        s = Summary(source_errors=self.refresh(org_id, default, self.force_sources))
        with self._session(org_id) as db:
            items = repo.all_items(db)
            channels = repo.list_channels(db, enabled_only=True)
            defaults = default_thresholds(db)
            targets: list[tuple[int, str, notify.Notifier, set[str]]] = []
            for ch in channels:
                try:
                    notifier = notify.build(ch, self.box, allow_private=self.allow_private)
                    targets.append((ch.id, ch.name, notifier, channel_owners(ch.config)))
                except Exception as e:  # noqa: BLE001
                    log.error("channel unusable channel=%s err=%s", ch.name, e)
                    s.failed += 1
            s.channels = len(targets)
            s.items = len(items)
            owner_mail = repo.get_setting(db, SETTING_OWNER_EMAILS, "1") != "0"
            smtp = next(((i, n, nt) for i, n, nt, _o in targets if isinstance(nt, notify.SmtpNotifier)), None)
            owner_cache: dict[str, str] = {}
            today: date = self.clock().astimezone(self.zone).date()
            for item in items:
                res = evaluate(item.expiry_date, today, effective_thresholds(item.threshold_list, defaults))
                if res.status == Status.EXPIRED:
                    s.expired += 1
                elif res.status == Status.DUE7:
                    s.due7 += 1
                if not res.has_due:
                    continue
                if item.snoozed_until and today <= item.snoozed_until:
                    continue  # snoozed: nothing is recorded, so the alert goes out after the snooze ends
                for ch_id, ch_name, notifier, owners in targets:
                    if owners and item.owner.strip().lower() not in owners:
                        continue
                    if repo.alert_state(db, item.id, res.threshold, item.expiry_date, ch_id) == c.ALERT_SENT:
                        continue
                    try:
                        notifier.send(build_message(item, res, self.base_url))
                        repo.record_alert(db, item.id, res.threshold, item.expiry_date, ch_id, c.ALERT_SENT)
                        s.sent += 1
                    except Exception as e:  # noqa: BLE001 - record and retry on the next evaluation
                        repo.record_alert(db, item.id, res.threshold, item.expiry_date, ch_id, c.ALERT_FAILED, str(e))
                        s.failed += 1
                        log.warning("alert delivery failed item=%d channel=%s err=%s", item.id, ch_name, e)
                if owner_mail and smtp:
                    who = item.owner_email.strip() or self._owner_address(db, item.owner, owner_cache)
                    if who:
                        self._email_owner(db, item, res, smtp, s, who)
                db.commit()  # persist after each item so a crash never loses delivery records
            self._digest(db, items, targets, today, s)
            db.commit()
        return s

    @staticmethod
    def _owner_address(db: Session, owner: str, cache: dict[str, str]) -> str:
        """The email of the user an owner name refers to (looked up once per run)."""
        if owner not in cache:
            cache[owner] = repo.resolve_owner_email(db, owner) if owner.strip() else ""
        return cache[owner]

    def _email_owner(self, db: Session, item: Item, res: Result, smtp: tuple, s: Summary, who: str) -> None:
        """Send the alert straight to the item's owner through the first email channel, once per threshold."""
        ch_id, ch_name, notifier = smtp
        key = who.lower()
        if repo.alert_state(db, item.id, res.threshold, item.expiry_date, ch_id, key) == c.ALERT_SENT:
            return
        try:
            notifier.for_recipient(who).send(build_message(item, res, self.base_url))
            repo.record_alert(db, item.id, res.threshold, item.expiry_date, ch_id, c.ALERT_SENT, recipient=key)
            s.sent += 1
        except Exception as e:  # noqa: BLE001 - recorded, retried on the next evaluation
            repo.record_alert(
                db, item.id, res.threshold, item.expiry_date, ch_id, c.ALERT_FAILED, str(e), recipient=key
            )
            s.failed += 1
            log.warning("owner email failed item=%d channel=%s err=%s", item.id, ch_name, e)

    def _digest(self, db: Session, items: list[Item], targets: list, today: date, s: Summary) -> None:
        """Send the weekly digest once on the chosen weekday, after the alerts."""
        if repo.get_setting(db, SETTING_DIGEST_ENABLED) != "1":
            return
        try:
            day = int(repo.get_setting(db, SETTING_DIGEST_DAY, "0"))
        except ValueError:
            day = 0
        if today.weekday() != day or repo.get_setting(db, SETTING_DIGEST_LAST) == today.isoformat():
            return
        delivered = False
        for _ch_id, ch_name, notifier, owners in targets:
            scoped = [i for i in items if not owners or i.owner.strip().lower() in owners]
            msg = build_digest(scoped, today, self.base_url)
            if msg is None:
                continue
            try:
                notifier.send(msg)
                delivered = True
                s.sent += 1
            except Exception as e:  # noqa: BLE001
                s.failed += 1
                log.warning("digest delivery failed channel=%s err=%s", ch_name, e)
        if delivered or not any(i.expiry_date <= today + timedelta(days=DIGEST_WINDOW_DAYS) for i in items):
            repo.set_setting(db, SETTING_DIGEST_LAST, today.isoformat())

    # -- background loop --------------------------------------------------

    def _tick(self) -> None:
        try:
            s = self.run_once()
            log.info(
                "evaluation complete items=%d expired=%d due7=%d sent=%d failed=%d",
                s.items,
                s.expired,
                s.due7,
                s.sent,
                s.failed,
            )
            with self.factory() as db:
                repo.purge_expired_sessions(db)
                repo.purge_pending_2fa(db, self.clock().timestamp())
                db.commit()
        except RunLockedError as e:
            log.info("evaluation skipped: %s", e)
        except Exception:
            log.exception("evaluation failed")

    def _loop(self) -> None:
        while not self._stop.is_set():
            self._tick()
            self._stop.wait(self.interval)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="expirivo-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)


__all__ = ["Scheduler", "Summary", "build_message", "default_thresholds", "time"]
