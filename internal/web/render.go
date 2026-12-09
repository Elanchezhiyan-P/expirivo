package web

import (
	"bytes"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/engine"
	"github.com/Elanchezhiyan-P/expirivo/internal/model"
)

// Page is the data passed to every full page template.
type Page struct {
	Title   string
	Active  string
	User    *model.User
	CSRF    string
	Flash   string
	Error   string
	Version string
	Data    any
}

var flashMessages = map[string]string{
	"created":   "Item created.",
	"saved":     "Changes saved.",
	"deleted":   "Item deleted.",
	"channel":   "Channel saved.",
	"chdel":     "Channel deleted.",
	"user":      "User created.",
	"userupd":   "User updated.",
	"thr":       "Default thresholds saved.",
	"loggedout": "You have been signed out.",
	"probe":     "Probing started. Reload in a few seconds to see results.",
	"probedel":  "Target removed.",
	"tokendel":  "Token revoked.",
}

func funcMap() template.FuncMap {
	return template.FuncMap{
		"typeLabel":  model.TypeLabel,
		"fmtDate":    func(t time.Time) string { return t.Format("2 Jan 2006") },
		"isoDate":    func(t time.Time) string { return t.Format(model.DateLayout) },
		"fmtTime":    func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
		"statusText": func(s engine.Status) string { return s.Label() },
		"thr":        model.FormatThresholds,
		"thrLabel": func(t int) string {
			if t == engine.ExpiredThreshold {
				return "expired"
			}
			return strconv.Itoa(t) + " days"
		},
		"join": strings.Join,
	}
}

func (s *Server) page(r *http.Request, title, active string, data any) *Page {
	p := &Page{
		Title: title, Active: active, User: userFrom(r.Context()), CSRF: csrfFrom(r.Context()),
		Version: s.opt.Version, Data: data,
	}
	if k := r.URL.Query().Get("ok"); k != "" {
		p.Flash = flashMessages[k]
	}
	return p
}

// render executes a full page template into a buffer first so that a template
// error never produces a half written page.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, p *Page) {
	if lf, ok := p.Data.(*loginForm); ok && s.opt.OIDC != nil {
		lf.OIDC = s.opt.OIDC.Name()
	}
	t := s.pages[name]
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", p); err != nil {
		s.opt.Log.Error("render failed", "page", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

// fragment renders a named partial (used for HTMX responses).
func (s *Server) fragment(w http.ResponseWriter, status int, page, name string, data any) {
	var buf bytes.Buffer
	if err := s.pages[page].ExecuteTemplate(&buf, name, data); err != nil {
		s.opt.Log.Error("render fragment failed", "fragment", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func isHTMX(r *http.Request) bool { return r.Header.Get("HX-Request") == "true" }

type errorData struct{ Heading, Message string }

// renderError shows the error page, or an inline alert for HTMX requests.
func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, heading, msg string) {
	if isHTMX(r) {
		w.Header().Set("HX-Retarget", "#messages")
		w.Header().Set("HX-Reswap", "innerHTML")
		s.fragment(w, status, "error", "alert", errorData{heading, msg})
		return
	}
	p := &Page{Title: heading, User: userFrom(r.Context()), CSRF: csrfFrom(r.Context()),
		Version: s.opt.Version, Data: errorData{heading, msg}}
	s.render(w, r, status, "error", p)
}

// queryWith returns a copy of v with key set (or removed when val is empty).
func queryWith(v url.Values, key, val string) string {
	c := url.Values{}
	for k, vs := range v {
		c[k] = append([]string(nil), vs...)
	}
	if val == "" {
		c.Del(key)
	} else {
		c.Set(key, val)
	}
	return c.Encode()
}

// modal renders a dialog body fragment (loaded into the page dialog by HTMX).
func (s *Server) modal(w http.ResponseWriter, r *http.Request, page, name string, data any) {
	s.fragment(w, http.StatusOK, page, name, &Page{CSRF: csrfFrom(r.Context()), Data: data})
}
