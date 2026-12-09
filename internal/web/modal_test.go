package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func hx(csrf string) map[string]string {
	return map[string]string{"HX-Request": "true", csrfHeader: csrf}
}

func TestDialogFragmentsForHTMXAndFullPagesWithout(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	e.post("/items", url.Values{"name": {"Edge cert"}, "type": {"certificate"}, "expiry_date": {"2027-01-01"}})
	e.post("/settings/channels", url.Values{"kind": {"webhook"}, "name": {"hook"}, "webhook_url": {"https://hooks.example.com/x"}, "enabled": {"on"}})

	cases := []struct{ path, title string }{
		{"/items/new", "New item"},
		{"/items/1/edit", "Edit item"},
		{"/items/1/delete", "Delete this item?"},
		{"/settings/channels/new?kind=smtp", "New SMTP channel"},
		{"/settings/channels/new?kind=webhook", "New webhook channel"},
		{"/settings/channels/1/edit", "Edit webhook channel"},
	}
	for _, tc := range cases {
		frag := e.do("GET", tc.path, nil, map[string]string{"HX-Request": "true"})
		if frag.Code != 200 || strings.Contains(frag.body(), "<html") || !strings.Contains(frag.body(), `id="modal-title"`) ||
			!strings.Contains(frag.body(), tc.title) || !strings.Contains(frag.body(), "data-close") || !strings.Contains(frag.body(), "hx-post") {
			t.Errorf("%s fragment wrong (status %d): %s", tc.path, frag.Code, frag.body())
		}
		if !strings.Contains(frag.body(), `value="`+e.cookies[csrfCookie]+`"`) {
			t.Errorf("%s fragment lacks the CSRF token", tc.path)
		}
		// without HTMX the same URL is still a complete page (no-JS fallback)
		page := e.get(tc.path)
		if page.Code != 200 || !strings.Contains(page.body(), "<html") {
			t.Errorf("%s full page fallback broken: %d", tc.path, page.Code)
		}
	}
	// the buttons that open dialogs carry hx-get with the dialog target
	if list := e.get("/items"); !strings.Contains(list.body(), `hx-get="/items/new"`) || !strings.Contains(list.body(), `id="modal"`) {
		t.Error("items page lacks the dialog or its trigger")
	}
}

func TestDialogValidationErrorsStayInTheDialog(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()

	r := e.do("POST", "/items", url.Values{"name": {""}, "type": {"certificate"}, "expiry_date": {"bad"}}, hx(e.cookies[csrfCookie]))
	if r.Code != http.StatusUnprocessableEntity || strings.Contains(r.body(), "<html") || !strings.Contains(r.body(), `id="item-form"`) ||
		!strings.Contains(r.body(), "Enter a name.") {
		t.Fatalf("item form error shape wrong: %d", r.Code)
	}
	r = e.do("POST", "/settings/channels", url.Values{"kind": {"smtp"}, "name": {""}, "host": {""}, "port": {"x"}}, hx(e.cookies[csrfCookie]))
	if r.Code != http.StatusUnprocessableEntity || strings.Contains(r.body(), "<html") || !strings.Contains(r.body(), `id="channel-form"`) ||
		!strings.Contains(r.body(), "Enter the SMTP host.") || strings.Contains(r.body(), "modal-title") {
		t.Fatalf("channel form error should return only the form: %d %s", r.Code, r.body())
	}
	// success redirects the page (HX-Redirect), it does not swap content
	r = e.do("POST", "/settings/channels", url.Values{"kind": {"webhook"}, "name": {"ok"}, "webhook_url": {"https://hooks.example.com/y"}, "enabled": {"on"}}, hx(e.cookies[csrfCookie]))
	if r.Code != http.StatusNoContent || !strings.HasPrefix(r.Header().Get("HX-Redirect"), "/settings") {
		t.Fatalf("channel create success = %d %q", r.Code, r.Header().Get("HX-Redirect"))
	}
	e.post("/items", url.Values{"name": {"Del me"}, "type": {"other"}, "expiry_date": {"2027-01-01"}})
	r = e.do("POST", "/items/1/delete", url.Values{}, hx(e.cookies[csrfCookie]))
	if r.Code != http.StatusNoContent || !strings.HasPrefix(r.Header().Get("HX-Redirect"), "/items") {
		t.Fatalf("htmx delete = %d %q", r.Code, r.Header().Get("HX-Redirect"))
	}
}

func TestDialogIsOnlyForSignedInUsers(t *testing.T) {
	e := newEnv(t, false)
	e.setupAndLogin()
	anon := &env{t: t, st: e.st, h: e.h, cookies: map[string]string{}}
	if page := anon.get("/login"); strings.Contains(page.body(), `id="modal"`) {
		t.Fatal("login page must not contain the dialog")
	}
	r := anon.do("GET", "/items/new", nil, map[string]string{"HX-Request": "true"})
	if r.Code != http.StatusNoContent || r.Header().Get("HX-Redirect") != "/login" {
		t.Fatalf("anonymous dialog request = %d %q", r.Code, r.Header().Get("HX-Redirect"))
	}
}
