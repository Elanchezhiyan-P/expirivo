package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
)

func TestProbesAdminOnlyValidationAndCreate(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()

	if r := e.get("/settings/probes"); r.Code != 200 || !strings.Contains(r.body(), "Nothing here yet") {
		t.Fatalf("empty state missing: %d", r.Code)
	}
	r := e.post("/settings/probes", url.Values{"value": {"example.com"}})
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body(), "use host:port") {
		t.Fatalf("invalid target = %d", r.Code)
	}
	if r := e.post("/settings/probes", url.Values{"value": {"Example.com:443"}, "owner": {"ops"}, "tags": {"Prod"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("create = %d: %s", r.Code, r.body())
	}
	if r := e.post("/settings/probes", url.Values{"value": {"example.com:443"}}); r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body(), "already exists") {
		t.Fatalf("duplicate = %d", r.Code)
	}
	if page := e.get("/settings/probes"); !strings.Contains(page.body(), "example.com:443") || !strings.Contains(page.body(), "not yet") {
		t.Fatal("target not listed (value must be lower-cased)")
	}

	// a non-admin cannot see or change probes
	e.post("/settings/users", url.Values{"username": {"bob"}, "role": {"user"}, "password": {testPassword}, "confirm": {testPassword}})
	bob := &env{t: t, st: e.st, h: e.h, cookies: map[string]string{}}
	bob.get("/login")
	bob.post("/login", url.Values{"username": {"bob"}, "password": {testPassword}})
	if r := bob.get("/settings/probes"); r.Code != http.StatusForbidden {
		t.Errorf("user GET probes = %d", r.Code)
	}
	if r := bob.post("/settings/probes", url.Values{"value": {"evil.example:443"}}); r.Code != http.StatusForbidden {
		t.Errorf("user POST probes = %d", r.Code)
	}
	if r := bob.post("/settings/probes/1/delete", nil); r.Code != http.StatusForbidden {
		t.Errorf("user delete probe = %d", r.Code)
	}
	if r := e.post("/settings/probes/1/delete", nil); r.Code != http.StatusSeeOther {
		t.Errorf("admin delete probe = %d", r.Code)
	}
}

func TestManagedItemsAreReadOnly(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	exp := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := e.st.SyncSource(context.Background(), model.SourceInventory, []model.Discovered{
		{ExternalID: "inv-1", Name: "Managed item", Type: model.TypeLicense, ExpiryDate: exp},
	}, nil); err != nil {
		t.Fatal(err)
	}
	detail := e.get("/items/1")
	if detail.Code != 200 || !strings.Contains(detail.body(), "read-only") || strings.Contains(detail.body(), "/items/1/edit") ||
		strings.Contains(detail.body(), "/items/1/delete") {
		t.Fatalf("detail should show read-only notice and no edit/delete links (status %d)", detail.Code)
	}
	for _, p := range []string{"/items/1/edit", "/items/1/delete"} {
		if r := e.get(p); r.Code != http.StatusForbidden {
			t.Errorf("GET %s = %d, want 403", p, r.Code)
		}
	}
	form := url.Values{"name": {"hacked"}, "type": {"api_key"}, "expiry_date": {"2030-01-01"}}
	if r := e.post("/items/1", form); r.Code != http.StatusForbidden {
		t.Errorf("update managed item = %d, want 403", r.Code)
	}
	if r := e.post("/items/1/delete", nil); r.Code != http.StatusForbidden {
		t.Errorf("delete managed item = %d, want 403", r.Code)
	}
	if it, _ := e.st.GetItem(context.Background(), 1); it == nil || it.Name != "Managed item" {
		t.Fatal("managed item was modified")
	}
}

func TestDomainsPageUsesRDAPKind(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	if r := e.get("/settings/domains"); r.Code != 200 || !strings.Contains(r.body(), "Domains (RDAP)") || !strings.Contains(r.body(), "Nothing here yet") {
		t.Fatalf("domains page = %d", r.Code)
	}
	if r := e.post("/settings/domains", url.Values{"value": {"https://example.com/x"}}); r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body(), "enter a domain name") {
		t.Fatalf("invalid domain = %d", r.Code)
	}
	if r := e.post("/settings/domains", url.Values{"value": {"Example.COM."}, "owner": {"legal"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("create domain = %d: %s", r.Code, r.body())
	}
	ts, _ := e.st.ListTargets(context.Background(), model.TargetRDAP)
	if len(ts) != 1 || ts[0].Value != "example.com" {
		t.Fatalf("stored targets = %+v", ts)
	}
	// the TLS page must not list RDAP targets
	if page := e.get("/settings/probes"); strings.Contains(page.body(), "legal") {
		t.Fatal("kinds leaked into each other")
	}
	if r := e.post("/settings/domains/"+"1/delete", nil); r.Code != http.StatusSeeOther {
		t.Fatalf("delete domain = %d", r.Code)
	}
}
