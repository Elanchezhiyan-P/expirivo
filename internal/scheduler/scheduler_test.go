package scheduler

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/engine"
	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/notify"
	"github.com/Elanchezhiyan-P/expirivo/internal/secrets"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
	"github.com/Elanchezhiyan-P/expirivo/internal/testutil"
)

type fixture struct {
	s      *Scheduler
	st     *store.Store
	now    time.Time
	hits   atomic.Int32
	status atomic.Int32
	itemID int64
}

func newFixture(t *testing.T, expiry string) *fixture {
	t.Helper()
	f := &fixture{now: time.Date(2026, 6, 15, 9, 0, 0, 0, time.UTC)}
	f.status.Store(200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		w.WriteHeader(int(f.status.Load()))
	}))
	t.Cleanup(srv.Close)

	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(testutil.TempDir(t), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	box, _ := secrets.NewBox(make([]byte, 32))
	sealed, _ := box.Seal(srv.URL)
	if err := st.CreateChannel(ctx, &model.Channel{Name: "hook", Kind: model.ChannelWebhook, Enabled: true, SecretEnc: sealed, Config: map[string]string{}}); err != nil {
		t.Fatal(err)
	}
	d, _ := time.Parse(model.DateLayout, expiry)
	it := &model.Item{Name: "cert", Type: model.TypeCertificate, ExpiryDate: d}
	if err := st.CreateItem(ctx, it); err != nil {
		t.Fatal(err)
	}
	f.itemID, f.st = it.ID, st
	f.s = &Scheduler{
		Store: st, Box: box, Clock: engine.ClockFunc(func() time.Time { return f.now }), Location: time.UTC,
		Notify: notify.Options{AllowPrivateTargets: true}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Interval: time.Hour,
	}
	return f
}

func (f *fixture) run(t *testing.T) Summary {
	t.Helper()
	sum, err := f.s.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

func TestAlertFiresOncePerThreshold(t *testing.T) {
	f := newFixture(t, "2026-06-20") // 5 days left: threshold 7 is due
	if sum := f.run(t); sum.Sent != 1 || f.hits.Load() != 1 {
		t.Fatalf("first run: %+v hits=%d", sum, f.hits.Load())
	}
	if sum := f.run(t); sum.Sent != 0 || f.hits.Load() != 1 {
		t.Fatalf("second run must not resend: %+v hits=%d", sum, f.hits.Load())
	}
	f.now = f.now.AddDate(0, 0, 4) // 1 day left: threshold 1
	if sum := f.run(t); sum.Sent != 1 {
		t.Fatalf("threshold 1: %+v", sum)
	}
	f.now = f.now.AddDate(0, 0, 2) // expired
	if sum := f.run(t); sum.Sent != 1 || sum.Expired != 1 {
		t.Fatalf("expired alert: %+v", sum)
	}
	if sum := f.run(t); sum.Sent != 0 {
		t.Fatalf("expired alert repeated: %+v", sum)
	}
	hist, _ := f.st.ListAlerts(context.Background(), f.itemID)
	if len(hist) != 3 {
		t.Fatalf("history rows = %d, want 3 (7, 1, expired)", len(hist))
	}
}

func TestAlreadyExpiredItemAlertsOnFirstEvaluation(t *testing.T) {
	f := newFixture(t, "2026-06-01")
	if sum := f.run(t); sum.Sent != 1 || sum.Expired != 1 {
		t.Fatalf("expired on first run: %+v", sum)
	}
}

func TestAlertResetsWhenExpiryDateChanges(t *testing.T) {
	f := newFixture(t, "2026-06-20")
	f.run(t)
	ctx := context.Background()
	it, _ := f.st.GetItem(ctx, f.itemID)
	it.ExpiryDate = it.ExpiryDate.AddDate(0, 0, 3) // 8 days left: no threshold due yet (14 is)
	_ = f.st.UpdateItem(ctx, it)
	if sum := f.run(t); sum.Sent != 1 {
		t.Fatalf("renewed item should alert again for the new date: %+v", sum)
	}
	if f.hits.Load() != 2 {
		t.Fatalf("hits = %d, want 2", f.hits.Load())
	}
}

func TestFailedDeliveryRetriesUntilSent(t *testing.T) {
	f := newFixture(t, "2026-06-20")
	f.status.Store(500)
	if sum := f.run(t); sum.Sent != 0 || sum.Failed != 1 {
		t.Fatalf("failing run: %+v", sum)
	}
	f.status.Store(200)
	if sum := f.run(t); sum.Sent != 1 {
		t.Fatalf("retry should succeed: %+v", sum)
	}
	if sum := f.run(t); sum.Sent != 0 {
		t.Fatalf("no resend after success: %+v", sum)
	}
	hist, _ := f.st.ListAlerts(context.Background(), f.itemID)
	if len(hist) != 1 || hist[0].Status != model.AlertSent || hist[0].Attempts != 2 {
		t.Fatalf("history = %+v", hist)
	}
}

func TestPerItemThresholdOverride(t *testing.T) {
	f := newFixture(t, "2026-06-20") // 5 days left
	ctx := context.Background()
	it, _ := f.st.GetItem(ctx, f.itemID)
	it.Thresholds = []int{2}
	_ = f.st.UpdateItem(ctx, it)
	if sum := f.run(t); sum.Sent != 0 {
		t.Fatalf("override of 2 days must not alert at 5 days: %+v", sum)
	}
}

func TestDisabledChannelIsSkipped(t *testing.T) {
	f := newFixture(t, "2026-06-20")
	ch, _ := f.st.GetChannel(context.Background(), 1)
	ch.Enabled = false
	_ = f.st.UpdateChannel(context.Background(), ch)
	if sum := f.run(t); sum.Sent != 0 || sum.Channels != 0 {
		t.Fatalf("disabled channel used: %+v", sum)
	}
}
