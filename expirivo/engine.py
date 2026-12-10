"""Threshold engine: pure functions, the caller injects "today"."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta
from enum import StrEnum

from .constants import DEFAULT_THRESHOLDS, EXPIRED_THRESHOLD


class Status(StrEnum):
    EXPIRED = "expired"
    DUE7 = "due7"
    DUE30 = "due30"
    HEALTHY = "healthy"

    @property
    def label(self) -> str:
        return {
            Status.EXPIRED: "Expired",
            Status.DUE7: "Due within 7 days",
            Status.DUE30: "Due within 30 days",
            Status.HEALTHY: "Healthy",
        }[self]


STATUSES = [Status.EXPIRED, Status.DUE7, Status.DUE30, Status.HEALTHY]


@dataclass(frozen=True)
class Result:
    status: Status
    days: int
    # The alert threshold currently due; EXPIRED_THRESHOLD (0) means expired.
    threshold: int | None = None

    @property
    def has_due(self) -> bool:
        return self.threshold is not None


def days_until(expiry: date, today: date) -> int:
    """Whole days until expiry. An item that expires today has 0 days left and is still active."""
    return (expiry - today).days


def status_for_days(days: int) -> Status:
    if days < 0:
        return Status.EXPIRED
    if days <= 7:
        return Status.DUE7
    if days <= 30:
        return Status.DUE30
    return Status.HEALTHY


def evaluate(expiry: date, today: date, thresholds: list[int]) -> Result:
    """Status plus the single threshold that is due.

    When several thresholds are already crossed (an item created with five days
    left) only the tightest one is returned, so there are no catch-up floods.
    """
    days = days_until(expiry, today)
    if days < 0:
        return Result(Status.EXPIRED, days, EXPIRED_THRESHOLD)
    crossed = [t for t in thresholds if days <= t]
    return Result(status_for_days(days), days, min(crossed) if crossed else None)


def effective_thresholds(item: list[int], defaults: list[int]) -> list[int]:
    return item or defaults or list(DEFAULT_THRESHOLDS)


def status_bounds(status: Status, today: date) -> tuple[date | None, date | None]:
    """Inclusive expiry-date range for a status (None means open)."""
    d = timedelta
    match status:
        case Status.EXPIRED:
            return None, today - d(days=1)
        case Status.DUE7:
            return today, today + d(days=7)
        case Status.DUE30:
            return today + d(days=8), today + d(days=30)
        case _:
            return today + d(days=31), None
