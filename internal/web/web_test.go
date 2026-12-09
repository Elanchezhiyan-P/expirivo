package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/auth"
	"github.com/Elanchezhiyan-P/expirivo/internal/engine"
	"github.com/Elanchezhiyan-P/expirivo/internal/notify"
	"github.com/Elanchezhiyan-P/expirivo/internal/secrets"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
	"github.com/Elanchezhiyan-P/expirivo/internal/testutil"
)

const testPassword = "correct horse battery"

type env struct {
	t       *testing.T
	st      *store.Store
	h       http.Handler
	cookies map[string]string
	allow   bool
}

func newEnv(t *testing.T, allowPrivate bool) *env { return newEnvWith(t, allowPrivate, nil) }

func newEnvWith(t *testing.T, allowPrivate bool, mod func(*Options)) *env {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(testutil.TempDir(t), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	box, _ := secrets.NewBox(make([]byte, 32))
	clock := engine.ClockFunc(func() time.Time { return time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC) })
	opt := Options{
		Store: st, Box: box, Clock: clock, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Hasher: auth.NewHasher(auth.Params{MemoryKiB: 64, Time: 1, Threads: 1, KeyLen: 32, SaltLen: 16}, 2),
		Notify: notify.Options{AllowPrivateTargets: allowPrivate}, Version: "test",
	}
	if mod != nil {
		mod(&opt)
	}
	srv, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, st: st, h: srv.Handler(), cookies: map[string]string{}, allow: allowPrivate}
}

type resp struct {
	*httptest.ResponseRecorder
}

func (r resp) body() string { return r.Body.String() }

func (e *env) do(method, path string, form url.Values, hdr map[string]string) resp {
	e.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequestWithContext(context.Background(), method, path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for n, v := range e.cookies {
		req.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(e.cookies, c.Name)
		} else {
			e.cookies[c.Name] = c.Value
		}
	}
	return resp{rec}
}

func (e *env) get(path string) resp { return e.do("GET", path, nil, nil) }

// post sends a form with the CSRF token taken from the CSRF cookie.
func (e *env) post(path string, form url.Values) resp {
	if e.cookies[csrfCookie] == "" {
		e.get("/login")
	}
	if form == nil {
		form = url.Values{}
	}
	form.Set(csrfField, e.cookies[csrfCookie])
	return e.do("POST", path, form, nil)
}

func (e *env) setupAndLogin() {
	e.t.Helper()
	e.get("/setup")
	if r := e.post("/setup", url.Values{"username": {"admin"}, "password": {testPassword}, "confirm": {testPassword}}); r.Code != http.StatusSeeOther {
		e.t.Fatalf("setup status = %d: %s", r.Code, r.body())
	}
	if r := e.post("/login", url.Values{"username": {"admin"}, "password": {testPassword}}); r.Code != http.StatusSeeOther {
		e.t.Fatalf("login status = %d: %s", r.Code, r.body())
	}
}

func TestFirstRunRedirectsToSetup(t *testing.T) {
	e := newEnv(t, false)
	for _, p := range []string{"/", "/items", "/login"} {
		r := e.get(p)
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/setup" {
			t.Errorf("%s -> %d %q, want redirect to /setup", p, r.Code, r.Header().Get("Location"))
		}
	}
	if r := e.get("/healthz"); r.Code != 200 || !strings.Contains(r.body(), "ok") {
		t.Fatalf("healthz = %d %s", r.Code, r.body())
	}
}

func TestSetupValidationAndOneShot(t *testing.T) {
	e := newEnv(t, false)
	e.get("/setup")
	r := e.post("/setup", url.Values{"username": {"a"}, "password": {"short"}, "confirm": {"different"}})
	if r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid setup status = %d", r.Code)
	}
	for _, want := range []string{"Use 3-64 letters", "Use at least 12 characters"} {
		if !strings.Contains(r.body(), want) {
			t.Errorf("missing inline error %q", want)
		}
	}
	e.setupAndLogin()
	if r := e.get("/setup"); r.Code != http.StatusSeeOther {
		t.Fatalf("setup after completion = %d, want redirect", r.Code)
	}
	if r := e.post("/setup", url.Values{"username": {"evil"}, "password": {testPassword}, "confirm": {testPassword}}); r.Code != http.StatusForbidden {
		t.Fatalf("second setup status = %d, want 403", r.Code)
	}
}

func TestCSRFProtection(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	form := func() url.Values {
		return url.Values{"name": {"x"}, "type": {"api_key"}, "expiry_date": {"2027-01-01"}}
	}
	// no token
	if r := e.do("POST", "/items", form(), nil); r.Code != http.StatusForbidden {
		t.Errorf("no token = %d, want 403", r.Code)
	}
	// wrong token
	f := form()
	f.Set(csrfField, "wrong")
	if r := e.do("POST", "/items", f, nil); r.Code != http.StatusForbidden {
		t.Errorf("wrong token = %d, want 403", r.Code)
	}
	// cross-site request even with a valid token
	f = form()
	f.Set(csrfField, e.cookies[csrfCookie])
	if r := e.do("POST", "/items", f, map[string]string{"Sec-Fetch-Site": "cross-site"}); r.Code != http.StatusForbidden {
		t.Errorf("cross-site = %d, want 403", r.Code)
	}
	if r := e.do("POST", "/items", f, map[string]string{"Origin": "https://evil.example"}); r.Code != http.StatusForbidden {
		t.Errorf("foreign origin = %d, want 403", r.Code)
	}
	// HTMX style: token in header
	r := e.do("POST", "/items", form(), map[string]string{csrfHeader: e.cookies[csrfCookie], "HX-Request": "true"})
	if r.Code != http.StatusNoContent || !strings.HasPrefix(r.Header().Get("HX-Redirect"), "/items/") {
		t.Errorf("htmx header token = %d %q", r.Code, r.Header().Get("HX-Redirect"))
	}
	// HTMX failure is an inline alert, not a full page
	r = e.do("POST", "/items", form(), map[string]string{"HX-Request": "true"})
	if r.Code != http.StatusForbidden || strings.Contains(r.body(), "<html") || r.Header().Get("HX-Retarget") != "#messages" {
		t.Errorf("htmx csrf failure shape wrong: %d retarget=%q", r.Code, r.Header().Get("HX-Retarget"))
	}
}

func TestLoginCookiesGenericErrorAndRateLimit(t *testing.T) {
	e := newEnv(t, false)
	e.get("/setup")
	e.post("/setup", url.Values{"username": {"admin"}, "password": {testPassword}, "confirm": {testPassword}})

	r := e.post("/login", url.Values{"username": {"nobody"}, "password": {"whatever-long-pw"}})
	r2 := e.post("/login", url.Values{"username": {"admin"}, "password": {"wrong-password-1"}})
	if r.Code != 401 || r2.Code != 401 || !strings.Contains(r.body(), "Invalid username or password.") ||
		!strings.Contains(r2.body(), "Invalid username or password.") {
		t.Fatalf("unknown user and bad password must give the same 401 message: %d %d", r.Code, r2.Code)
	}
	for i := 0; i < 3; i++ {
		e.post("/login", url.Values{"username": {"admin"}, "password": {"wrong-password-1"}})
	}
	if r := e.post("/login", url.Values{"username": {"admin"}, "password": {testPassword}}); r.Code != http.StatusTooManyRequests {
		t.Fatalf("after 5 failures status = %d, want 429 even with correct password", r.Code)
	}

	// fresh env: check the session cookie attributes on success
	e = newEnv(t, false)
	e.setupAndLogin()
	var found bool
	e2 := newEnv(t, false)
	e2.get("/setup")
	e2.post("/setup", url.Values{"username": {"admin"}, "password": {testPassword}, "confirm": {testPassword}})
	rr := e2.post("/login", url.Values{"username": {"admin"}, "password": {testPassword}})
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookie {
			found = true
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
				t.Errorf("session cookie attributes wrong: %+v", c)
			}
		}
	}
	if !found {
		t.Fatal("no session cookie issued")
	}
}

func TestAuthRequiredAndHeaders(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	anon := &env{t: t, st: e.st, h: e.h, cookies: map[string]string{}}
	if r := anon.get("/items"); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/login" {
		t.Fatalf("anonymous /items = %d %q", r.Code, r.Header().Get("Location"))
	}
	r := anon.do("GET", "/items", nil, map[string]string{"HX-Request": "true"})
	if r.Code != http.StatusNoContent || r.Header().Get("HX-Redirect") != "/login" {
		t.Fatalf("anonymous htmx = %d %q", r.Code, r.Header().Get("HX-Redirect"))
	}
	h := e.get("/").Header()
	for _, k := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if h.Get(k) == "" {
			t.Errorf("missing security header %s", k)
		}
	}
	if csp := h.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Errorf("CSP too weak: %s", csp)
	}
}

func TestItemValidationCreateListEscapeDelete(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()

	r := e.post("/items", url.Values{"name": {""}, "type": {"bogus"}, "expiry_date": {"31/12/2026"},
		"renewal_link": {"javascript:alert(1)"}, "thresholds": {"0,abc"}})
	if r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid item status = %d", r.Code)
	}
	for _, want := range []string{"Enter a name.", "Choose a type.", "Enter a date as YYYY-MM-DD.", "http:// or https://", "invalid threshold"} {
		if !strings.Contains(r.body(), want) {
			t.Errorf("missing inline error %q", want)
		}
	}

	xss := `<script>alert(1)</script>`
	r = e.post("/items", url.Values{"name": {xss}, "type": {"certificate"}, "expiry_date": {"2026-06-20"},
		"owner": {"alice"}, "tags": {"Prod, web"}})
	if r.Code != http.StatusSeeOther {
		t.Fatalf("create status = %d: %s", r.Code, r.body())
	}
	loc := r.Header().Get("Location")
	detail := e.get(strings.Split(loc, "?")[0])
	if detail.Code != 200 || strings.Contains(detail.body(), xss) || !strings.Contains(detail.body(), "&lt;script&gt;") {
		t.Fatalf("name not escaped on detail page (status %d)", detail.Code)
	}

	e.post("/items", url.Values{"name": {"other"}, "type": {"domain"}, "expiry_date": {"2027-12-31"}, "owner": {"bob"}})
	full := e.get("/items")
	if !strings.Contains(full.body(), "<html") || !strings.Contains(full.body(), "2 items") {
		t.Fatalf("full list page wrong")
	}
	frag := e.do("GET", "/items?owner=bob&sort=name", nil, map[string]string{"HX-Request": "true"})
	if strings.Contains(frag.body(), "<html") || !strings.Contains(frag.body(), "other") || strings.Contains(frag.body(), "alert(1)") {
		t.Fatalf("htmx list should return only the filtered table fragment")
	}
	empty := e.do("GET", "/items?q=zzzz", nil, map[string]string{"HX-Request": "true"})
	if !strings.Contains(empty.body(), "No items match these filters") {
		t.Fatalf("filtered empty state missing")
	}
	dash := e.get("/")
	if !strings.Contains(dash.body(), "Due within 7 days") || !strings.Contains(dash.body(), "Healthy") {
		t.Fatalf("dashboard missing status labels")
	}

	// delete requires a confirmation step and a valid token
	id := strings.TrimPrefix(strings.Split(loc, "?")[0], "/items/")
	if c := e.get("/items/" + id + "/delete"); c.Code != 200 || !strings.Contains(c.body(), "cannot be undone") {
		t.Fatalf("confirm page missing")
	}
	if r := e.do("POST", "/items/"+id+"/delete", url.Values{}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("delete without token = %d", r.Code)
	}
	if r := e.post("/items/"+id+"/delete", nil); r.Code != http.StatusSeeOther {
		t.Fatalf("delete = %d", r.Code)
	}
	if r := e.get("/items/" + id); r.Code != http.StatusNotFound {
		t.Fatalf("deleted item status = %d", r.Code)
	}
}

func TestEmptyStatesAndNotFound(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	if r := e.get("/"); !strings.Contains(r.body(), "Add your first item") {
		t.Error("dashboard empty state missing")
	}
	if r := e.get("/items"); !strings.Contains(r.body(), "Nothing is being tracked yet") {
		t.Error("items empty state missing")
	}
	if r := e.get("/settings"); !strings.Contains(r.body(), "No channels yet") {
		t.Error("channels empty state missing")
	}
	if r := e.get("/items/9999"); r.Code != http.StatusNotFound || !strings.Contains(r.body(), "Item not found") {
		t.Errorf("missing item: %d", r.Code)
	}
	if r := e.get("/nope"); r.Code != http.StatusNotFound {
		t.Errorf("unknown path: %d", r.Code)
	}
}

func TestRolesRestrictAdminAreas(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	if r := e.post("/settings/users", url.Values{"username": {"bob"}, "role": {"user"}, "password": {testPassword}, "confirm": {testPassword}}); r.Code != http.StatusSeeOther {
		t.Fatalf("create user = %d: %s", r.Code, r.body())
	}
	e.post("/items", url.Values{"name": {"k"}, "type": {"api_key"}, "expiry_date": {"2027-01-01"}})

	bob := &env{t: t, st: e.st, h: e.h, cookies: map[string]string{}}
	bob.get("/login")
	if r := bob.post("/login", url.Values{"username": {"bob"}, "password": {testPassword}}); r.Code != http.StatusSeeOther {
		t.Fatalf("bob login = %d", r.Code)
	}
	for _, p := range []string{"/settings", "/settings/users", "/items/1/delete"} {
		if r := bob.get(p); r.Code != http.StatusForbidden {
			t.Errorf("user GET %s = %d, want 403", p, r.Code)
		}
	}
	if r := bob.post("/items/1/delete", nil); r.Code != http.StatusForbidden {
		t.Errorf("user delete = %d, want 403", r.Code)
	}
	if r := bob.post("/items", url.Values{"name": {"mine"}, "type": {"other"}, "expiry_date": {"2027-02-02"}}); r.Code != http.StatusSeeOther {
		t.Errorf("user create item = %d, want redirect", r.Code)
	}
	// the last active admin cannot be demoted or disabled
	if r := e.post("/settings/users/1/role", url.Values{"role": {"user"}}); r.Code != http.StatusConflict {
		t.Errorf("demote last admin = %d, want 409", r.Code)
	}
	if r := e.post("/settings/users/1/status", url.Values{"disabled": {"1"}}); r.Code != http.StatusConflict {
		t.Errorf("disable last admin = %d, want 409", r.Code)
	}
}

func TestChannelSecretsEncryptedAndTestSend(t *testing.T) {
	var gotBody string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(200)
	}))
	defer target.Close()

	e := newEnv(t, true)
	e.setupAndLogin()
	r := e.post("/settings/channels", url.Values{"kind": {"webhook"}, "name": {"hook"}, "webhook_url": {target.URL + "/secret-path"}, "enabled": {"on"}})
	if r.Code != http.StatusSeeOther {
		t.Fatalf("create channel = %d: %s", r.Code, r.body())
	}
	ch, err := e.st.GetChannel(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ch.SecretEnc, "secret-path") || !strings.HasPrefix(ch.SecretEnc, "v1:") {
		t.Fatalf("webhook URL not encrypted in DB: %q", ch.SecretEnc)
	}
	if page := e.get("/settings/channels/1/edit"); strings.Contains(page.body(), "secret-path") {
		t.Fatal("secret echoed back into the edit form")
	}
	tr := e.do("POST", "/settings/channels/1/test", url.Values{}, map[string]string{"HX-Request": "true", csrfHeader: e.cookies[csrfCookie]})
	if tr.Code != 200 || !strings.Contains(tr.body(), "Test message sent.") || !strings.Contains(gotBody, `"event":"test"`) {
		t.Fatalf("test send failed: %d %s (webhook got %q)", tr.Code, tr.body(), gotBody)
	}
}

func TestWebhookBlocksPrivateTargetsByDefault(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer target.Close()
	e := newEnv(t, false)
	e.setupAndLogin()
	e.post("/settings/channels", url.Values{"kind": {"webhook"}, "name": {"hook"}, "webhook_url": {target.URL}, "enabled": {"on"}})
	tr := e.do("POST", "/settings/channels/1/test", url.Values{}, map[string]string{"HX-Request": "true", csrfHeader: e.cookies[csrfCookie]})
	if !strings.Contains(tr.body(), "not allowed") {
		t.Fatalf("loopback webhook should be blocked, got: %s", tr.body())
	}
}

func TestSettingsThresholds(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	if r := e.post("/settings/thresholds", url.Values{"thresholds": {"abc"}}); r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body(), "invalid threshold") {
		t.Fatalf("bad thresholds = %d", r.Code)
	}
	if r := e.post("/settings/thresholds", url.Values{"thresholds": {"60, 5,5"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("good thresholds = %d", r.Code)
	}
	if v, _ := e.st.GetSetting(context.Background(), "default_thresholds", ""); v != "60,5" {
		t.Fatalf("stored thresholds = %q", v)
	}
}

// doRaw sends a request with a raw string body (used for JSON).
func (e *env) doRaw(method, path, body string, hdr map[string]string) resp {
	e.t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for n, v := range e.cookies {
		req.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return resp{rec}
}
