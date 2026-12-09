package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/engine"
	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/testutil"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(testutil.TempDir(t), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func day(s string) time.Time {
	d, _ := time.Parse(model.DateLayout, s)
	return d
}

func TestMigrationsIdempotentAndWAL(t *testing.T) {
	path := filepath.Join(testutil.TempDir(t), "m.db")
	ctx := context.Background()
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	var mode string
	if err := s.db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q, %v", mode, err)
	}
	_ = s.Close()
	s2, err := Open(ctx, path) // second open must not re-apply migrations
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	var n int
	_ = s2.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&n)
	entries, _ := migrationsFS.ReadDir("migrations")
	if n != len(entries) {
		t.Fatalf("schema_migrations rows = %d, want %d", n, len(entries))
	}
}

func TestFirstAdminOnlyOnce(t *testing.T) {
	s, ctx := open(t), context.Background()
	if _, err := s.CreateFirstAdmin(ctx, "admin", "", "hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateFirstAdmin(ctx, "other", "", "hash"); !errors.Is(err, ErrConflict) {
		t.Fatalf("second first-admin err = %v, want ErrConflict", err)
	}
	if _, err := s.CreateUser(ctx, "ADMIN", "", "h", model.RoleUser); !errors.Is(err, ErrConflict) {
		// usernames are unique case-sensitively in storage; lookup is case-insensitive
		if err != nil {
			t.Fatal(err)
		}
	}
	u, err := s.GetUserByUsername(ctx, "AdMiN")
	if err != nil || u.Role != model.RoleAdmin {
		t.Fatalf("lookup: %v %+v", err, u)
	}
}

func TestSessions(t *testing.T) {
	s, ctx := open(t), context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	u, _ := s.CreateFirstAdmin(ctx, "admin", "", "h")
	if err := s.CreateSession(ctx, "tokhash", u.ID, time.Hour); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSessionUser(ctx, "tokhash"); err != nil || got.ID != u.ID {
		t.Fatalf("session lookup: %v", err)
	}
	if _, err := s.GetSessionUser(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown session err = %v", err)
	}
	now = now.Add(2 * time.Hour)
	if _, err := s.GetSessionUser(ctx, "tokhash"); !errors.Is(err, ErrNotFound) {
		t.Fatal("expired session accepted")
	}
	now = now.Add(-2 * time.Hour)
	_ = s.SetUserDisabled(ctx, u.ID, true)
	if _, err := s.GetSessionUser(ctx, "tokhash"); !errors.Is(err, ErrNotFound) {
		t.Fatal("disabled user session accepted")
	}
}

func seed(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	items := []*model.Item{
		{Name: "api.example.com cert", Type: model.TypeCertificate, Owner: "alice", ExpiryDate: day("2026-06-10"), Tags: []string{"Prod", "web"}},
		{Name: "example.com domain", Type: model.TypeDomain, Owner: "bob", ExpiryDate: day("2026-06-20"), Tags: []string{"prod"}},
		{Name: "CI deploy key", Type: model.TypeAPIKey, Owner: "alice", ExpiryDate: day("2026-07-10")},
		{Name: "Support contract", Type: model.TypeContract, Owner: "carol", ExpiryDate: day("2026-12-01"), Tags: []string{"vendor"}},
		{Name: "100%_literal", Type: model.TypeOther, ExpiryDate: day("2026-06-15")},
	}
	for _, it := range items {
		if err := s.CreateItem(ctx, it); err != nil {
			t.Fatal(err)
		}
	}
}

func TestItemCRUDAndTags(t *testing.T) {
	s, ctx := open(t), context.Background()
	it := &model.Item{Name: "x", Type: model.TypeAPIKey, ExpiryDate: day("2026-07-01"), Tags: []string{" B ", "a", "b"}, Thresholds: []int{3, 10}}
	if err := s.CreateItem(ctx, it); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetItem(ctx, it.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Tags) != 2 || got.Tags[0] != "a" || got.Tags[1] != "b" {
		t.Fatalf("tags = %v", got.Tags)
	}
	if len(got.Thresholds) != 2 {
		t.Fatalf("thresholds = %v", got.Thresholds)
	}
	got.Name, got.Tags = "renamed", []string{"z"}
	if err := s.UpdateItem(ctx, got); err != nil {
		t.Fatal(err)
	}
	again, _ := s.GetItem(ctx, it.ID)
	if again.Name != "renamed" || len(again.Tags) != 1 || again.Tags[0] != "z" {
		t.Fatalf("update not applied: %+v", again)
	}
	if err := s.DeleteItem(ctx, it.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetItem(ctx, it.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete err = %v", err)
	}
	if err := s.DeleteItem(ctx, it.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double delete err = %v", err)
	}
}

func TestListFilterSortPaginate(t *testing.T) {
	s, ctx := open(t), context.Background()
	seed(t, s)
	today := day("2026-06-15")
	list := func(f ListFilter) ([]*model.Item, int) {
		t.Helper()
		f.Today = today
		items, total, err := s.ListItems(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return items, total
	}
	if items, total := list(ListFilter{}); total != 5 || items[0].Name != "api.example.com cert" {
		t.Fatalf("default order wrong: total=%d first=%s", total, items[0].Name)
	}
	if items, _ := list(ListFilter{Sort: "-expiry"}); items[0].Name != "Support contract" {
		t.Fatalf("-expiry first = %s", items[0].Name)
	}
	if _, total := list(ListFilter{Q: "EXAMPLE"}); total != 2 {
		t.Fatalf("case-insensitive search total = %d", total)
	}
	if items, total := list(ListFilter{Q: "100%_"}); total != 1 || items[0].Name != "100%_literal" {
		t.Fatalf("LIKE wildcards not escaped: %d", total)
	}
	if _, total := list(ListFilter{Type: model.TypeDomain}); total != 1 {
		t.Fatalf("type filter total = %d", total)
	}
	if _, total := list(ListFilter{Owner: "alice"}); total != 2 {
		t.Fatalf("owner filter total = %d", total)
	}
	if items, total := list(ListFilter{Tag: "PROD"}); total != 2 || len(items[0].Tags) == 0 {
		t.Fatalf("tag filter total = %d", total)
	}
	for st, want := range map[engine.Status]int{
		engine.StatusExpired: 1, engine.StatusDue7: 2, engine.StatusDue30: 1, engine.StatusHealthy: 1,
	} {
		if _, total := list(ListFilter{Status: st}); total != want {
			t.Errorf("status %s total = %d, want %d", st, total, want)
		}
	}
	counts, err := s.StatusCounts(ctx, today)
	if err != nil || counts[engine.StatusDue7] != 2 {
		t.Fatalf("StatusCounts = %v, %v", counts, err)
	}
	page2, total := list(ListFilter{PageSize: 2, Page: 2})
	if total != 5 || len(page2) != 2 {
		t.Fatalf("page 2: total=%d len=%d", total, len(page2))
	}
	owners, tags, err := s.Facets(ctx)
	if err != nil || len(owners) != 3 || len(tags) != 3 {
		t.Fatalf("facets: %v %v %v", owners, tags, err)
	}
}

func TestAlertsFireOnceKeyAndRetry(t *testing.T) {
	s, ctx := open(t), context.Background()
	it := &model.Item{Name: "x", Type: model.TypeAPIKey, ExpiryDate: day("2026-07-01")}
	_ = s.CreateItem(ctx, it)
	ch := &model.Channel{Name: "hook", Kind: model.ChannelWebhook, Enabled: true, Config: map[string]string{}}
	if err := s.CreateChannel(ctx, ch); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateChannel(ctx, &model.Channel{Name: "hook", Kind: model.ChannelWebhook}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate channel err = %v", err)
	}
	a := &model.Alert{ItemID: it.ID, Threshold: 7, ExpiryDate: it.ExpiryDate, ChannelID: ch.ID, Status: model.AlertFailed, Error: "boom"}
	_ = s.RecordAlert(ctx, a)
	if st, _ := s.AlertState(ctx, it.ID, 7, it.ExpiryDate, ch.ID); st != model.AlertFailed {
		t.Fatalf("state = %q, want failed", st)
	}
	a.Status, a.Error = model.AlertSent, ""
	_ = s.RecordAlert(ctx, a)
	if st, _ := s.AlertState(ctx, it.ID, 7, it.ExpiryDate, ch.ID); st != model.AlertSent {
		t.Fatalf("state = %q, want sent", st)
	}
	a.Status = model.AlertFailed // a later failure must not downgrade a sent row
	_ = s.RecordAlert(ctx, a)
	if st, _ := s.AlertState(ctx, it.ID, 7, it.ExpiryDate, ch.ID); st != model.AlertSent {
		t.Fatal("sent alert was downgraded")
	}
	// A new expiry date is a new key: the alert resets.
	if st, _ := s.AlertState(ctx, it.ID, 7, day("2027-07-01"), ch.ID); st != "" {
		t.Fatalf("new expiry date should have no alert, got %q", st)
	}
	hist, err := s.ListAlerts(ctx, it.ID)
	if err != nil || len(hist) != 1 || hist[0].Attempts != 2 {
		t.Fatalf("history = %+v, %v", hist, err)
	}
}

func TestSettings(t *testing.T) {
	s, ctx := open(t), context.Background()
	if v, _ := s.GetSetting(ctx, "k", "def"); v != "def" {
		t.Fatalf("default = %q", v)
	}
	_ = s.SetSetting(ctx, "k", "1")
	_ = s.SetSetting(ctx, "k", "2")
	if v, _ := s.GetSetting(ctx, "k", "def"); v != "2" {
		t.Fatalf("value = %q", v)
	}
}
