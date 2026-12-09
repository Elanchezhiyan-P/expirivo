package rdap

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
	"github.com/Elanchezhiyan-P/expirivo/internal/testutil"
)

type fixture struct {
	src            *Source
	st             *store.Store
	bootstrapCalls atomic.Int32
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{}
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/dns.json", func(w http.ResponseWriter, r *http.Request) {
		f.bootstrapCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"services": [][][]string{
			{{"com", "net"}, {srv.URL + "/rdap/"}},
			{{"org"}, {srv.URL + "/rdap/"}},
		}})
	})
	mux.HandleFunc("/rdap/domain/example.com", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"events": []map[string]string{
			{"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"},
			{"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
		}})
	})
	mux.HandleFunc("/rdap/domain/noexpiry.org", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"events": []map[string]string{{"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"}}})
	})
	mux.HandleFunc("/rdap/domain/limited.org", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) })
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	st, err := store.Open(context.Background(), filepath.Join(testutil.TempDir(t), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f.st = st
	f.src = &Source{Store: st, AllowPrivate: true, BootstrapURL: srv.URL + "/dns.json"}
	return f
}

func TestLookup(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	got, err := f.src.Lookup(ctx, "example.com")
	if err != nil || !got.Equal(time.Date(2027, 8, 13, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("Lookup = %v, %v", got, err)
	}
	if _, err := f.src.Lookup(ctx, "again.com"); err == nil {
		t.Fatal("unknown domain should fail")
	}
	if f.bootstrapCalls.Load() != 1 {
		t.Fatalf("bootstrap fetched %d times, want cached once", f.bootstrapCalls.Load())
	}
	for domain, want := range map[string]string{
		"nope.xyz":      "no RDAP service",
		"noexpiry.org":  "does not publish",
		"limited.org":   "rate limited",
		"bad_name.com":  "enter a domain name",
		"example.com:1": "enter a domain name",
	} {
		_, err := f.src.Lookup(ctx, domain)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want containing %q", domain, err, want)
		}
	}
}

func TestDiscoverKeepsFailures(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for _, d := range []string{"example.com", "limited.org"} {
		if err := f.st.CreateTarget(ctx, &model.Target{Kind: model.TargetRDAP, Value: d, Owner: "ops"}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := f.src.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 1 || res.Items[0].Type != model.TypeDomain || res.Items[0].ExternalID != "example.com" {
		t.Fatalf("items = %+v", res.Items)
	}
	if len(res.Keep) != 1 || res.Keep[0] != "limited.org" {
		t.Fatalf("keep = %v", res.Keep)
	}
	if f.src.Name() != model.SourceRDAP || f.src.MinInterval() != 6*time.Hour {
		t.Fatal("source metadata wrong")
	}
}

func TestBootstrapFailureIsReported(t *testing.T) {
	st, err := store.Open(context.Background(), filepath.Join(testutil.TempDir(t), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	src := &Source{Store: st, AllowPrivate: true, BootstrapURL: "http://127.0.0.1:1/dns.json"}
	if _, err := src.Lookup(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "bootstrap") {
		t.Fatalf("err = %v", err)
	}
}

func TestBlockedByDefault(t *testing.T) {
	f := newFixture(t)
	guarded := &Source{Store: f.st, AllowPrivate: false, BootstrapURL: f.src.BootstrapURL}
	if _, err := guarded.Lookup(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("loopback bootstrap must be blocked, got %v", err)
	}
}
