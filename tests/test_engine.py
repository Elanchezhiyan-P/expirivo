from datetime import UTC, date, datetime
from zoneinfo import ZoneInfo

import pytest

from expirivo.constants import ThresholdError, format_thresholds, parse_thresholds, today_in
from expirivo.engine import Status, effective_thresholds, evaluate, status_bounds

TODAY = date(2026, 6, 15)
DEFAULTS = [30, 14, 7, 1]


@pytest.mark.parametrize(
    ("expiry", "thresholds", "status", "days", "due"),
    [
        ("2026-12-31", DEFAULTS, Status.HEALTHY, 199, None),
        ("2026-07-16", DEFAULTS, Status.HEALTHY, 31, None),
        ("2026-07-15", DEFAULTS, Status.DUE30, 30, 30),
        ("2026-07-05", DEFAULTS, Status.DUE30, 20, 30),
        ("2026-06-29", DEFAULTS, Status.DUE30, 14, 14),
        ("2026-06-23", DEFAULTS, Status.DUE30, 8, 14),
        ("2026-06-22", DEFAULTS, Status.DUE7, 7, 7),
        ("2026-06-17", DEFAULTS, Status.DUE7, 2, 7),
        ("2026-06-16", DEFAULTS, Status.DUE7, 1, 1),
        ("2026-06-15", DEFAULTS, Status.DUE7, 0, 1),  # expires today: still active
        ("2026-06-14", DEFAULTS, Status.EXPIRED, -1, 0),
        ("2025-01-01", DEFAULTS, Status.EXPIRED, -530, 0),
        ("2026-06-20", [3], Status.DUE7, 5, None),
        ("2026-06-18", [3], Status.DUE7, 3, 3),
        ("2026-06-16", [], Status.DUE7, 1, None),
    ],
)
def test_evaluate(expiry, thresholds, status, days, due):
    r = evaluate(date.fromisoformat(expiry), TODAY, thresholds)
    assert (r.status, r.days, r.threshold) == (status, days, due)


def test_extending_expiry_clears_due_threshold():
    assert evaluate(date(2026, 6, 20), TODAY, DEFAULTS).has_due
    assert not evaluate(date(2027, 6, 20), TODAY, DEFAULTS).has_due


def test_today_uses_zone():
    now = datetime(2026, 6, 14, 20, 0, tzinfo=UTC)  # already 15 June in Kolkata
    assert today_in(now, ZoneInfo("Asia/Kolkata")) == date(2026, 6, 15)
    assert today_in(now, ZoneInfo("UTC")) == date(2026, 6, 14)


def test_status_bounds():
    assert status_bounds(Status.EXPIRED, TODAY) == (None, date(2026, 6, 14))
    assert status_bounds(Status.DUE7, TODAY) == (TODAY, date(2026, 6, 22))
    assert status_bounds(Status.DUE30, TODAY) == (date(2026, 6, 23), date(2026, 7, 15))
    assert status_bounds(Status.HEALTHY, TODAY) == (date(2026, 7, 16), None)


def test_effective_thresholds():
    assert effective_thresholds([5], [30]) == [5]
    assert effective_thresholds([], [30]) == [30]
    assert effective_thresholds([], []) == [30, 14, 7, 1]


def test_parse_thresholds():
    assert parse_thresholds("60, 5,5, 30") == [60, 30, 5]
    assert parse_thresholds("") == []
    assert format_thresholds([30, 7]) == "30,7"
    for bad in ("0", "abc", "400", "5,-1"):
        with pytest.raises(ThresholdError):
            parse_thresholds(bad)
