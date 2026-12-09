// Package engine evaluates expiry status and decides which alert threshold is
// currently due. It is pure: callers inject the current time.
package engine

import (
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
)

// Clock supplies the current time. Tests inject a fixed clock.
type Clock interface{ Now() time.Time }

// ClockFunc adapts a function to Clock.
type ClockFunc func() time.Time

// Now implements Clock.
func (f ClockFunc) Now() time.Time { return f() }

// SystemClock returns the wall clock.
func SystemClock() Clock { return ClockFunc(time.Now) }

// Status buckets used by the dashboard and filters.
type Status string

// Status values.
const (
	StatusExpired Status = "expired"
	StatusDue7    Status = "due7"
	StatusDue30   Status = "due30"
	StatusHealthy Status = "healthy"
)

// Statuses lists all statuses in severity order.
var Statuses = []Status{StatusExpired, StatusDue7, StatusDue30, StatusHealthy}

// Label is the human text shown next to the status (never colour alone).
func (s Status) Label() string {
	switch s {
	case StatusExpired:
		return "Expired"
	case StatusDue7:
		return "Due within 7 days"
	case StatusDue30:
		return "Due within 30 days"
	default:
		return "Healthy"
	}
}

// ExpiredThreshold is the pseudo threshold recorded for the expired alert.
const ExpiredThreshold = 0

// Result is the evaluation of one item at one moment.
type Result struct {
	Status Status
	// Days is the number of calendar days until expiry; negative when expired.
	Days int
	// Threshold is the alert threshold currently due. Valid only when HasDue.
	// ExpiredThreshold (0) means the item has expired.
	Threshold int
	HasDue    bool
}

// Today returns the calendar date of now in loc, as UTC midnight so that
// subtraction yields whole days regardless of daylight saving changes.
func Today(now time.Time, loc *time.Location) time.Time {
	if loc == nil {
		loc = time.UTC
	}
	y, m, d := now.In(loc).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// DaysUntil returns whole days from today until expiry. An item that expires
// today has 0 days remaining and is still active.
func DaysUntil(expiry, today time.Time) int {
	return int(expiry.Sub(today).Hours() / 24)
}

// StatusForDays maps remaining days to a status bucket.
func StatusForDays(days int) Status {
	switch {
	case days < 0:
		return StatusExpired
	case days <= 7:
		return StatusDue7
	case days <= 30:
		return StatusDue30
	default:
		return StatusHealthy
	}
}

// Evaluate computes the status of an item and the single alert threshold that
// is due. When several thresholds have been crossed (for example an item
// created with five days left), only the tightest one is returned, so users
// are not flooded with catch-up alerts. thresholds must be sorted descending.
func Evaluate(expiry, today time.Time, thresholds []int) Result {
	days := DaysUntil(expiry, today)
	res := Result{Status: StatusForDays(days), Days: days}
	if days < 0 {
		res.Threshold, res.HasDue = ExpiredThreshold, true
		return res
	}
	for _, t := range thresholds {
		if days <= t && (!res.HasDue || t < res.Threshold) {
			res.Threshold, res.HasDue = t, true
		}
	}
	return res
}

// EffectiveThresholds returns the item override when set, else the defaults.
func EffectiveThresholds(item []int, defaults []int) []int {
	if len(item) > 0 {
		return item
	}
	if len(defaults) > 0 {
		return defaults
	}
	return model.DefaultThresholds
}

// StatusBounds returns the inclusive expiry date range, as strings in
// model.DateLayout, that corresponds to a status. Empty strings mean the
// bound is open. Used to translate status filters into portable SQL.
func StatusBounds(s Status, today time.Time) (from, to string) {
	f := func(d time.Time) string { return d.Format(model.DateLayout) }
	switch s {
	case StatusExpired:
		return "", f(today.AddDate(0, 0, -1))
	case StatusDue7:
		return f(today), f(today.AddDate(0, 0, 7))
	case StatusDue30:
		return f(today.AddDate(0, 0, 8)), f(today.AddDate(0, 0, 30))
	case StatusHealthy:
		return f(today.AddDate(0, 0, 31)), ""
	}
	return "", ""
}
