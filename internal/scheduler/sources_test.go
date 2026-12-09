package scheduler

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/source"
)

type fakeSource struct {
	name     string
	items    []model.Discovered
	err      error
	runs     int
	interval time.Duration
}

func (f *fakeSource) Name() string { return f.name }
func (f *fakeSource) Discover(context.Context) (source.Result, error) {
	f.runs++
	return source.Result{Items: f.items}, f.err
}

type throttled struct{ *fakeSource }

func (t throttled) MinInterval() time.Duration { return t.interval }

func TestExitCode(t *testing.T) {
	tests := []struct {
		name string
		sum  Summary
		want int
	}{
		{"all healthy", Summary{Items: 5}, 0},
		{"due soon", Summary{Items: 5, Due7: 1}, 1},
		{"expired", Summary{Items: 5, Expired: 1}, 1},
		{"delivery failure wins over expired", Summary{Expired: 1, Failed: 1}, 2},
		{"source failure", Summary{SourceErrors: 1}, 2},
	}
	for _, tc := range tests {
		if got := tc.sum.ExitCode(); got != tc.want {
			t.Errorf("%s: exit code = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestSourcesAreSyncedBeforeEvaluation(t *testing.T) {
	f := newFixture(t, "2030-01-01") // the seeded UI item is healthy
	d, _ := time.Parse(model.DateLayout, "2026-06-18")
	src := &fakeSource{name: model.SourceInventory, items: []model.Discovered{
		{ExternalID: "x", Name: "from inventory", Type: model.TypeAPIKey, ExpiryDate: d},
	}}
	f.s.Sources = []source.Source{src}
	sum := f.run(t)
	if sum.Items != 2 || sum.Due7 != 1 || sum.Sent != 1 {
		t.Fatalf("discovered item must be evaluated and alerted in the same run: %+v", sum)
	}
	if sum.ExitCode() != 1 {
		t.Fatalf("exit code = %d", sum.ExitCode())
	}
}

func TestFailingSourceKeepsItemsAndCountsError(t *testing.T) {
	f := newFixture(t, "2030-01-01")
	d, _ := time.Parse(model.DateLayout, "2030-02-01")
	src := &fakeSource{name: model.SourceInventory, items: []model.Discovered{
		{ExternalID: "x", Name: "n", Type: model.TypeAPIKey, ExpiryDate: d},
	}}
	f.s.Sources = []source.Source{src}
	f.run(t)
	src.err = errors.New("file is invalid")
	src.items = nil
	sum := f.run(t)
	if sum.SourceErrors != 1 || sum.Items != 2 || sum.ExitCode() != 2 {
		t.Fatalf("failing source must not delete items: %+v", sum)
	}
}

func TestThrottledSourceRunsAtMostOncePerInterval(t *testing.T) {
	f := newFixture(t, "2030-01-01")
	inner := &fakeSource{name: model.SourceTLSProbe, interval: time.Hour}
	f.s.Sources = []source.Source{throttled{inner}}
	f.run(t)
	f.run(t)
	if inner.runs != 1 {
		t.Fatalf("runs = %d, want 1 inside the interval", inner.runs)
	}
	f.now = f.now.Add(61 * time.Minute)
	f.run(t)
	if inner.runs != 2 {
		t.Fatalf("runs = %d, want 2 after the interval", inner.runs)
	}
	f.s.ForceSources = true // check mode ignores throttling
	f.run(t)
	if inner.runs != 3 {
		t.Fatalf("forced run count = %d, want 3", inner.runs)
	}
}

func TestRefreshByName(t *testing.T) {
	f := newFixture(t, "2030-01-01")
	inner := &fakeSource{name: model.SourceTLSProbe}
	f.s.Sources = []source.Source{inner}
	if err := f.s.RefreshByName(context.Background(), model.SourceTLSProbe); err != nil || inner.runs != 1 {
		t.Fatalf("RefreshByName: %v runs=%d", err, inner.runs)
	}
	if err := f.s.RefreshByName(context.Background(), "nope"); err == nil {
		t.Fatal("unknown source accepted")
	}
}
