package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Elanchezhiyan-P/expirivo/internal/auth"
)

var tokenRE = regexp.MustCompile(`exp_[A-Za-z0-9_-]{43}`)

// makeToken creates a token through the admin UI and returns the secret.
func makeToken(t *testing.T, e *env, name, scope string) string {
	t.Helper()
	r := e.post("/settings/tokens", url.Values{"name": {name}, "scope": {scope}})
	if r.Code != http.StatusOK {
		t.Fatalf("create token = %d: %s", r.Code, r.body())
	}
	tok := tokenRE.FindString(r.body())
	if tok == "" {
		t.Fatalf("token not shown after creation: %s", r.body())
	}
	return tok
}

func (e *env) api(method, path, token, body string) resp {
	e.t.Helper()
	hdr := map[string]string{}
	if token != "" {
		hdr["Authorization"] = "Bearer " + token
	}
	if body != "" {
		hdr["Content-Type"] = "application/json"
	}
	return e.doRaw(method, path, body, hdr)
}

func TestAPITokenLifecycleAndStorage(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	tok := makeToken(t, e, "ci", "read")

	// shown once: the list page must not contain the secret
	if page := e.get("/settings/tokens"); strings.Contains(page.body(), tok) || !strings.Contains(page.body(), "ci") {
		t.Fatal("secret must not be shown again")
	}
	// only the hash is stored
	toks, _ := e.st.ListAPITokens(t.Context())
	if len(toks) != 1 {
		t.Fatalf("tokens = %d", len(toks))
	}
	stored, err := e.st.GetAPITokenByHash(t.Context(), auth.HashToken(tok))
	if err != nil || stored.TokenHash == tok || len(stored.TokenHash) != 64 {
		t.Fatalf("token must be stored as a SHA-256 hash only: %v", err)
	}

	if r := e.api("GET", "/api/v1/summary", tok, ""); r.Code != 200 {
		t.Fatalf("valid token = %d", r.Code)
	}
	if r := e.post("/settings/tokens/1/delete", nil); r.Code != http.StatusSeeOther {
		t.Fatalf("revoke = %d", r.Code)
	}
	if r := e.api("GET", "/api/v1/summary", tok, ""); r.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token = %d, want 401", r.Code)
	}
}

func TestAPITokenAdminOnlyAndValidation(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	if r := e.post("/settings/tokens", url.Values{"name": {""}, "scope": {"root"}}); r.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(r.body(), "Enter a name") || !strings.Contains(r.body(), "Choose a scope") {
		t.Fatalf("validation = %d", r.Code)
	}
	e.post("/settings/users", url.Values{"username": {"bob"}, "role": {"user"}, "password": {testPassword}, "confirm": {testPassword}})
	bob := &env{t: t, st: e.st, h: e.h, cookies: map[string]string{}}
	bob.get("/login")
	bob.post("/login", url.Values{"username": {"bob"}, "password": {testPassword}})
	if r := bob.get("/settings/tokens"); r.Code != http.StatusForbidden {
		t.Errorf("user GET tokens = %d", r.Code)
	}
	if r := bob.post("/settings/tokens", url.Values{"name": {"x"}, "scope": {"write"}}); r.Code != http.StatusForbidden {
		t.Errorf("user POST tokens = %d", r.Code)
	}
}

func TestAPIAuthentication(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	read := makeToken(t, e, "reader", "read")
	write := makeToken(t, e, "writer", "write")
	anon := &env{t: t, st: e.st, h: e.h, cookies: map[string]string{}}

	for name, tok := range map[string]string{"none": "", "garbage": "exp_nope", "wrong prefix": "abc123"} {
		r := anon.api("GET", "/api/v1/summary", tok, "")
		if r.Code != http.StatusUnauthorized || r.Header().Get("WWW-Authenticate") == "" || !strings.Contains(r.body(), `"error"`) {
			t.Errorf("%s: %d %s", name, r.Code, r.body())
		}
	}
	// browser session cookies are not accepted by the API
	if r := e.api("GET", "/api/v1/summary", "", ""); r.Code != http.StatusUnauthorized {
		t.Errorf("session cookie must not authenticate the API: %d", r.Code)
	}
	body := `{"name":"n","type":"api_key","expires_on":"2027-01-01"}`
	if r := anon.api("PUT", "/api/v1/items/x1", read, body); r.Code != http.StatusForbidden {
		t.Errorf("read token PUT = %d, want 403", r.Code)
	}
	if r := anon.api("DELETE", "/api/v1/items/x1", read, ""); r.Code != http.StatusForbidden {
		t.Errorf("read token DELETE = %d, want 403", r.Code)
	}
	if r := anon.api("GET", "/api/v1/summary", write, ""); r.Code != 200 {
		t.Errorf("write token may read: %d", r.Code)
	}
	if r := anon.api("GET", "/api/v1/nope", write, ""); r.Code != http.StatusNotFound || !strings.Contains(r.body(), "unknown endpoint") {
		t.Errorf("unknown endpoint = %d", r.Code)
	}
	h := anon.api("GET", "/api/v1/summary", write, "").Header()
	if h.Get("Content-Security-Policy") == "" || h.Get("Cache-Control") != "no-store" || !strings.HasPrefix(h.Get("Content-Type"), "application/json") {
		t.Errorf("API headers wrong: %v", h)
	}
}

func TestAPIBruteForceIsLimited(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	good := makeToken(t, e, "ok", "read")
	anon := &env{t: t, st: e.st, h: e.h, cookies: map[string]string{}}
	var last int
	for i := 0; i < 25; i++ {
		last = anon.api("GET", "/api/v1/summary", "exp_wrongwrongwrongwrongwrongwrongwrongwrong", "").Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("after many failures status = %d, want 429", last)
	}
	if r := anon.api("GET", "/api/v1/summary", good, ""); r.Code != http.StatusTooManyRequests {
		t.Fatalf("even a valid token is refused while locked out: %d", r.Code)
	}
}

func decode(t *testing.T, r resp, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body.Bytes(), v); err != nil {
		t.Fatalf("bad JSON %q: %v", r.body(), err)
	}
}

func TestAPIReadEndpoints(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	for _, f := range []url.Values{
		{"name": {"cert A"}, "type": {"certificate"}, "expiry_date": {"2026-06-10"}, "owner": {"alice"}, "tags": {"prod"}},
		{"name": {"domain B"}, "type": {"domain"}, "expiry_date": {"2026-06-20"}, "owner": {"bob"}},
		{"name": {"key C"}, "type": {"api_key"}, "expiry_date": {"2027-06-20"}, "owner": {"alice"}},
	} {
		e.post("/items", f)
	}
	tok := makeToken(t, e, "ro", "read")
	anon := &env{t: t, st: e.st, h: e.h, cookies: map[string]string{}}

	var sum map[string]any
	decode(t, anon.api("GET", "/api/v1/summary", tok, ""), &sum)
	if sum["total"].(float64) != 3 || sum["expired"].(float64) != 1 || sum["due7"].(float64) != 1 || sum["healthy"].(float64) != 1 {
		t.Fatalf("summary = %v", sum)
	}

	var list struct {
		Items   []apiItemJSON `json:"items"`
		Total   int           `json:"total"`
		Page    int           `json:"page"`
		PerPage int           `json:"per_page"`
	}
	decode(t, anon.api("GET", "/api/v1/items?owner=alice&sort=-expiry", tok, ""), &list)
	if list.Total != 2 || list.Items[0].Name != "key C" || list.Items[0].Status != "healthy" || list.Items[1].Status != "expired" ||
		list.Items[1].DaysLeft != -5 || list.PerPage != 50 {
		t.Fatalf("list = %+v", list)
	}
	decode(t, anon.api("GET", "/api/v1/items?status=due7", tok, ""), &list)
	if list.Total != 1 || list.Items[0].Name != "domain B" {
		t.Fatalf("status filter = %+v", list)
	}
	decode(t, anon.api("GET", "/api/v1/items?per_page=1&page=2", tok, ""), &list)
	if len(list.Items) != 1 || list.Page != 2 || list.Total != 3 {
		t.Fatalf("pagination = %+v", list)
	}
	decode(t, anon.api("GET", "/api/v1/items?per_page=9999", tok, ""), &list)
	if list.PerPage != 100 {
		t.Fatalf("per_page cap = %d", list.PerPage)
	}

	var one apiItemJSON
	decode(t, anon.api("GET", "/api/v1/items/1", tok, ""), &one)
	if one.Name != "cert A" || one.ExpiresOn != "2026-06-10" || len(one.Tags) != 1 || one.Source != "ui" || one.Thresholds == nil {
		t.Fatalf("item = %+v", one)
	}
	if r := anon.api("GET", "/api/v1/items/999", tok, ""); r.Code != http.StatusNotFound {
		t.Errorf("missing item = %d", r.Code)
	}
	if r := anon.api("GET", "/api/v1/items/abc", tok, ""); r.Code != http.StatusBadRequest {
		t.Errorf("bad id = %d", r.Code)
	}
}

func TestAPIWriteEndpoints(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	tok := makeToken(t, e, "rw", "write")
	anon := &env{t: t, st: e.st, h: e.h, cookies: map[string]string{}}
	body := `{"name":"Payments key","type":"api_key","owner":"ops","tags":["Prod","vault"],"expires_on":"2027-03-01","thresholds":[60,10]}`

	r := anon.api("PUT", "/api/v1/items/pay-key", tok, body)
	var it apiItemJSON
	decode(t, r, &it)
	if r.Code != http.StatusCreated || it.Source != "api" || it.ExternalID != "pay-key" || len(it.Tags) != 2 || it.Thresholds[0] != 60 {
		t.Fatalf("create = %d %+v", r.Code, it)
	}
	first := it.ID
	r = anon.api("PUT", "/api/v1/items/pay-key", tok, strings.Replace(body, "2027-03-01", "2028-03-01", 1))
	decode(t, r, &it)
	if r.Code != http.StatusOK || it.ID != first || it.ExpiresOn != "2028-03-01" {
		t.Fatalf("idempotent update = %d id=%d (want %d) %+v", r.Code, it.ID, first, it)
	}

	// API items are managed by the integration, so the UI treats them as read-only
	if r := e.get("/items/" + strconv.FormatInt(first, 10) + "/edit"); r.Code != http.StatusForbidden {
		t.Errorf("UI edit of API item = %d, want 403", r.Code)
	}

	bad := map[string]string{
		`{"name":"","type":"api_key","expires_on":"2027-01-01"}`:                                       "name is required",
		`{"name":"n","type":"x","expires_on":"2027-01-01"}`:                                            "type must be",
		`{"name":"n","type":"api_key","expires_on":"01/01/2027"}`:                                      "expires_on",
		`{"name":"n","type":"api_key","expires_on":"2027-01-01","renewal_link":"javascript:alert(1)"}`: "renewal_link",
		`{"name":"n","type":"api_key","expires_on":"2027-01-01","thresholds":[0]}`:                     "thresholds",
	}
	for body, want := range bad {
		if r := anon.api("PUT", "/api/v1/items/bad", tok, body); r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body(), want) {
			t.Errorf("%s -> %d %s", body, r.Code, r.body())
		}
	}
	if r := anon.api("PUT", "/api/v1/items/bad", tok, `{"name":"n","type":"api_key","expires_on":"2027-01-01","admin":true}`); r.Code != http.StatusBadRequest {
		t.Errorf("unknown field = %d, want 400", r.Code)
	}
	if r := anon.api("PUT", "/api/v1/items/bad", tok, `not json`); r.Code != http.StatusBadRequest {
		t.Errorf("not json = %d", r.Code)
	}
	if r := anon.api("PUT", "/api/v1/items/bad", tok, `{"name":"`+strings.Repeat("a", 70000)+`"}`); r.Code != http.StatusBadRequest {
		t.Errorf("oversized body = %d, want 400", r.Code)
	}
	if r := anon.api("PUT", "/api/v1/items/bad%20id", tok, body); r.Code != http.StatusBadRequest {
		t.Errorf("bad external id = %d", r.Code)
	}

	// delete: API items only
	e.post("/items", url.Values{"name": {"ui item"}, "type": {"other"}, "expiry_date": {"2027-01-01"}})
	if r := anon.api("DELETE", "/api/v1/items/pay-key", tok, ""); r.Code != http.StatusNoContent {
		t.Errorf("delete = %d", r.Code)
	}
	if r := anon.api("DELETE", "/api/v1/items/pay-key", tok, ""); r.Code != http.StatusNotFound {
		t.Errorf("second delete = %d", r.Code)
	}
	if r := anon.api("GET", "/api/v1/items/"+strconv.FormatInt(first, 10), tok, ""); r.Code != http.StatusNotFound {
		t.Errorf("deleted item still readable: %d", r.Code)
	}
	if r := anon.api("DELETE", "/api/v1/items/2", tok, ""); r.Code != http.StatusNotFound {
		t.Errorf("the API must not delete UI items: %d", r.Code)
	}
}
