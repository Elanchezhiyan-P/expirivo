package engine

import (
	"testing"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
)

func date(s string) time.Time {
	d, err := time.Parse(model.DateLayout, s)
	if err != nil {
		panic(err)
	}
	return d
}

func TestEvaluate(t *testing.T) {
	today := date("2026-06-15")
	defaults := []int{30, 14, 7, 1}
	tests := []struct {
		name       string
		expiry     string
		thresholds []int
		wantStatus Status
		wantDays   int
		wantHasDue bool
		wantThr    int
	}{
		{"far future is healthy", "2026-12-31", defaults, StatusHealthy, 199, false, 0},
		{"31 days is healthy and not due", "2026-07-16", defaults, StatusHealthy, 31, false, 0},
		{"30 days crosses 30", "2026-07-15", defaults, StatusDue30, 30, true, 30},
		{"20 days still 30", "2026-07-05", defaults, StatusDue30, 20, true, 30},
		{"14 days crosses 14", "2026-06-29", defaults, StatusDue30, 14, true, 14},
		{"8 days is due30 bucket, threshold 14", "2026-06-23", defaults, StatusDue30, 8, true, 14},
		{"7 days crosses 7", "2026-06-22", defaults, StatusDue7, 7, true, 7},
		{"2 days stays at 7", "2026-06-17", defaults, StatusDue7, 2, true, 7},
		{"1 day crosses 1", "2026-06-16", defaults, StatusDue7, 1, true, 1},
		{"today is active, threshold 1", "2026-06-15", defaults, StatusDue7, 0, true, 1},
		{"yesterday is expired", "2026-06-14", defaults, StatusExpired, -1, true, ExpiredThreshold},
		{"long expired still expired alert", "2025-01-01", defaults, StatusExpired, -530, true, ExpiredThreshold},
		{"custom override 3 days", "2026-06-20", []int{3}, StatusDue7, 5, false, 0},
		{"custom override crossed", "2026-06-18", []int{3}, StatusDue7, 3, true, 3},
		{"no thresholds never due before expiry", "2026-06-16", nil, StatusDue7, 1, false, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate(date(tc.expiry), today, tc.thresholds)
			if got.Status != tc.wantStatus || got.Days != tc.wantDays || got.HasDue != tc.wantHasDue ||
				(tc.wantHasDue && got.Threshold != tc.wantThr) {
				t.Fatalf("Evaluate = %+v, want status=%s days=%d due=%v thr=%d",
					got, tc.wantStatus, tc.wantDays, tc.wantHasDue, tc.wantThr)
			}
		})
	}
}

func TestExpiryChangeResetsThreshold(t *testing.T) {
	today := date("2026-06-15")
	a := Evaluate(date("2026-06-20"), today, model.DefaultThresholds)
	b := Evaluate(date("2027-06-20"), today, model.DefaultThresholds)
	if !a.HasDue || b.HasDue {
		t.Fatalf("extending expiry should clear the due threshold: before=%+v after=%+v", a, b)
	}
}

func TestTodayUsesLocationAndClock(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skip("tzdata unavailable")
	}
	// 20:00 UTC on 14 June is already 15 June in Kolkata (UTC+5:30).
	clock := ClockFunc(func() time.Time { return time.Date(2026, 6, 14, 20, 0, 0, 0, time.UTC) })
	if got := Today(clock.Now(), loc); !got.Equal(date("2026-06-15")) {
		t.Fatalf("Today in Kolkata = %v", got)
	}
	if got := Today(clock.Now(), time.UTC); !got.Equal(date("2026-06-14")) {
		t.Fatalf("Today in UTC = %v", got)
	}
}

func TestStatusBounds(t *testing.T) {
	today := date("2026-06-15")
	tests := []struct {
		s        Status
		from, to string
	}{
		{StatusExpired, "", "2026-06-14"},
		{StatusDue7, "2026-06-15", "2026-06-22"},
		{StatusDue30, "2026-06-23", "2026-07-15"},
		{StatusHealthy, "2026-07-16", ""},
	}
	for _, tc := range tests {
		from, to := StatusBounds(tc.s, today)
		if from != tc.from || to != tc.to {
			t.Errorf("%s: got %q..%q want %q..%q", tc.s, from, to, tc.from, tc.to)
		}
	}
}

func TestEffectiveThresholds(t *testing.T) {
	if got := EffectiveThresholds([]int{5}, []int{30}); len(got) != 1 || got[0] != 5 {
		t.Fatalf("item override ignored: %v", got)
	}
	if got := EffectiveThresholds(nil, []int{30}); got[0] != 30 {
		t.Fatalf("defaults ignored: %v", got)
	}
	if got := EffectiveThresholds(nil, nil); len(got) != 4 {
		t.Fatalf("built-in defaults ignored: %v", got)
	}
}
