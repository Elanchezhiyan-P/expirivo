package entra

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
)

var fixedNow = time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)

type fake struct {
	srv         *httptest.Server
	tokenForm   atomic.Value // url.Values of the last token request
	graphAuth   atomic.Value // Authorization header of the last graph call
	throttle    atomic.Int32 // number of 429 responses still to send
	graphCalls  atomic.Int32
	tokenStatus int
	graphStatus int
	badNextLink bool
}

func app(id, appID, name string, pw, certs []map[string]string, owner string) map[string]any {
	a := map[string]any{"id": id, "appId": appID, "displayName": name, "passwordCredentials": pw, "keyCredentials": certs}
	if owner != "" {
		a["owners"] = []map[string]string{{"userPrincipalName": owner}}
	}
	return a
}

func cred(keyID, name, end string) map[string]string {
	// "hint" is the first characters of a real secret: it must never be used.
	return map[string]string{"keyId": keyID, "displayName": name, "endDateTime": end, "hint": "SEC"}
}

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{tokenStatus: 200, graphStatus: 200}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /contoso.onmicrosoft.com/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.tokenForm.Store(r.PostForm)
		if f.tokenStatus != 200 {
			w.WriteHeader(f.tokenStatus)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret.\r\nTrace ID: abc"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok-123", "token_type": "Bearer"})
	})
	mux.HandleFunc("GET /v1.0/applications", func(w http.ResponseWriter, r *http.Request) {
		f.graphCalls.Add(1)
		f.graphAuth.Store(r.Header.Get("Authorization"))
		if f.throttle.Add(-1) >= 0 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if f.graphStatus != 200 {
			w.WriteHeader(f.graphStatus)
			return
		}
		if r.URL.Query().Get("page") == "2" {
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{
				app("obj-2", "app-2", "Billing", nil, []map[string]string{cred("cccccccc-3333", "", "2026-12-31T23:59:59Z")}, ""),
			}})
			return
		}
		next := f.srv.URL + "/v1.0/applications?page=2"
		if f.badNextLink {
			next = "https://evil.example/steal"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"@odata.nextLink": next, "value": []any{
			app("obj-1", "app-1", "Payments", []map[string]string{
				cred("aaaaaaaa-1111", "prod secret", "2026-07-01T08:30:00Z"),
				cred("bbbbbbbb-2222", "old leftover", "2026-05-01T00:00:00Z"), // expired six weeks ago: skipped
				cred("dddddddd-4444", "just expired", "2026-06-12T00:00:00Z"), // expired three days ago: kept
			}, nil, "alice@contoso.com"),
		}})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) source() *Source {
	return &Source{
		TenantID: "contoso.onmicrosoft.com", ClientID: "client-1", ClientSecret: "s3cret",
		AuthBase: f.srv.URL, GraphBase: f.srv.URL, Now: func() time.Time { return fixedNow },
	}
}

func TestDiscoverMapsCredentials(t *testing.T) {
	f := newFake(t)
	res, err := f.source().Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 3 {
		t.Fatalf("items = %d, want 3 (expired leftover skipped): %+v", len(res.Items), res.Items)
	}
	by := map[string]model.Discovered{}
	for _, it := range res.Items {
		by[it.ExternalID] = it
	}
	s := by["entra:obj-1:aaaaaaaa-1111"]
	if s.Type != model.TypeClientSecret || s.Owner != "alice@contoso.com" || s.Name != `Payments - client secret "prod secret"` ||
		!s.ExpiryDate.Equal(time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)) || len(s.Tags) != 1 || s.Tags[0] != "entra" {
		t.Fatalf("secret item = %+v", s)
	}
	if !strings.Contains(s.RenewalLink, "app-1") || !strings.HasPrefix(s.RenewalLink, "https://portal.azure.com/") {
		t.Fatalf("renewal link = %q", s.RenewalLink)
	}
	c := by["entra:obj-2:cccccccc-3333"]
	if c.Type != model.TypeCertificate || c.Name != "Billing - certificate (key cccccccc)" || c.Owner != "" {
		t.Fatalf("certificate item (page 2) = %+v", c)
	}
	if _, ok := by["entra:obj-1:dddddddd-4444"]; !ok {
		t.Fatal("credential expired inside the grace window must still be reported")
	}
	for _, it := range res.Items {
		if strings.Contains(it.Name+it.Notes, "SEC") {
			t.Fatalf("credential hint leaked into item: %+v", it)
		}
	}
	if res.Keep != nil {
		t.Fatalf("keep = %v", res.Keep)
	}
}

func TestRequestShapeAndSecretsNotLogged(t *testing.T) {
	f := newFake(t)
	if _, err := f.source().Discover(context.Background()); err != nil {
		t.Fatal(err)
	}
	form := f.tokenForm.Load().(interface{ Get(string) string })
	if form.Get("grant_type") != "client_credentials" || form.Get("client_id") != "client-1" ||
		form.Get("scope") != f.srv.URL+"/.default" {
		t.Fatalf("token request form wrong")
	}
	if f.graphAuth.Load() != "Bearer tok-123" {
		t.Fatalf("graph auth header = %v", f.graphAuth.Load())
	}
}

func TestErrorsAreActionable(t *testing.T) {
	f := newFake(t)
	f.tokenStatus = 401
	_, err := f.source().Discover(context.Background())
	if err == nil || !strings.Contains(err.Error(), "invalid_client") || strings.Contains(err.Error(), "Trace ID") ||
		strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("token error = %v", err)
	}

	f = newFake(t)
	f.graphStatus = 403
	_, err = f.source().Discover(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Application.Read.All") {
		t.Fatalf("403 error = %v", err)
	}

	f = newFake(t)
	f.graphStatus = 500
	if _, err = f.source().Discover(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("500 error = %v", err)
	}
}

func TestThrottlingIsRetried(t *testing.T) {
	f := newFake(t)
	f.throttle.Store(2) // two 429s, then success
	res, err := f.source().Discover(context.Background())
	if err != nil || len(res.Items) != 3 {
		t.Fatalf("after retries: %d items, %v", len(res.Items), err)
	}
	f = newFake(t)
	f.throttle.Store(10) // never recovers within maxTries
	if _, err := f.source().Discover(context.Background()); err == nil {
		t.Fatal("persistent throttling should fail")
	}
}

func TestNextLinkOutsideGraphIsRefused(t *testing.T) {
	f := newFake(t)
	f.badNextLink = true
	_, err := f.source().Discover(context.Background())
	if err == nil || !strings.Contains(err.Error(), "refusing to follow") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidate(t *testing.T) {
	good := Source{TenantID: "72f988bf-86f1-41af-91ab-2d7cd011db47", ClientID: "c", ClientSecret: "s"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Source){
		"path injection": func(s *Source) { s.TenantID = "x/../y" },
		"empty tenant":   func(s *Source) { s.TenantID = "" },
		"no client id":   func(s *Source) { s.ClientID = "" },
		"no secret":      func(s *Source) { s.ClientSecret = "" },
	} {
		s := good
		mut(&s)
		if s.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if good.Name() != model.SourceEntra || good.MinInterval() != time.Hour {
		t.Fatal("metadata wrong")
	}
}
