// Package web is the server-rendered HTML interface (html/template + HTMX).
package web

import (
	"context"
	"embed"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/auth"
	"github.com/Elanchezhiyan-P/expirivo/internal/engine"
	"github.com/Elanchezhiyan-P/expirivo/internal/notify"
	"github.com/Elanchezhiyan-P/expirivo/internal/secrets"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
)

//go:embed templates/*.html
var templatesFS embed.FS

//go:embed static
var staticFS embed.FS

// Options configure the Server.
type Options struct {
	Store      *store.Store
	Box        *secrets.Box
	Hasher     *auth.Hasher
	Clock      engine.Clock
	Location   *time.Location
	Log        *slog.Logger
	Notify     notify.Options
	TrustProxy bool
	Version    string
	// SessionTTL defaults to 24 hours.
	SessionTTL time.Duration
}

// Server serves the web UI.
type Server struct {
	opt       Options
	pages     map[string]*template.Template
	limiter   *auth.Limiter
	setupDone atomic.Bool
}

var pageNames = []string{
	"setup", "login", "dashboard", "items", "item_form", "item_detail", "item_delete",
	"settings", "channel_form", "users", "error",
}

// New builds a Server and parses its templates.
func New(opt Options) (*Server, error) {
	if opt.SessionTTL == 0 {
		opt.SessionTTL = 24 * time.Hour
	}
	if opt.Clock == nil {
		opt.Clock = engine.SystemClock()
	}
	if opt.Location == nil {
		opt.Location = time.UTC
	}
	s := &Server{
		opt:     opt,
		pages:   map[string]*template.Template{},
		limiter: auth.NewLimiter(5, 15*time.Minute, opt.Clock.Now),
	}
	sub, err := fs.Sub(templatesFS, "templates")
	if err != nil {
		return nil, err
	}
	for _, name := range pageNames {
		t, err := template.New(name).Funcs(funcMap()).ParseFS(sub, "layout.html", "_*.html", name+".html")
		if err != nil {
			return nil, err
		}
		s.pages[name] = t
	}
	return s, nil
}

// Handler returns the full HTTP handler with middleware applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(http.FileServerFS(static))))
	mux.HandleFunc("GET /healthz", s.healthz)

	mux.HandleFunc("GET /setup", s.setupForm)
	mux.HandleFunc("POST /setup", s.setupSubmit)
	mux.HandleFunc("GET /login", s.loginForm)
	mux.HandleFunc("POST /login", s.loginSubmit)
	mux.HandleFunc("POST /logout", s.logout)

	user := func(h http.HandlerFunc) http.Handler { return s.requireUser(h) }
	admin := func(h http.HandlerFunc) http.Handler { return s.requireUser(s.requireAdmin(h)) }

	mux.Handle("GET /{$}", user(s.dashboard))
	mux.Handle("GET /items", user(s.itemList))
	mux.Handle("GET /items/new", user(s.itemNew))
	mux.Handle("POST /items", user(s.itemCreate))
	mux.Handle("GET /items/{id}", user(s.itemDetail))
	mux.Handle("GET /items/{id}/edit", user(s.itemEdit))
	mux.Handle("POST /items/{id}", user(s.itemUpdate))
	mux.Handle("GET /items/{id}/delete", admin(s.itemDeleteConfirm))
	mux.Handle("POST /items/{id}/delete", admin(s.itemDelete))

	mux.Handle("GET /settings", admin(s.settings))
	mux.Handle("POST /settings/thresholds", admin(s.settingsThresholds))
	mux.Handle("GET /settings/channels/new", admin(s.channelNew))
	mux.Handle("POST /settings/channels", admin(s.channelCreate))
	mux.Handle("GET /settings/channels/{id}/edit", admin(s.channelEdit))
	mux.Handle("POST /settings/channels/{id}", admin(s.channelUpdate))
	mux.Handle("POST /settings/channels/{id}/delete", admin(s.channelDelete))
	mux.Handle("POST /settings/channels/{id}/test", admin(s.channelTest))
	mux.Handle("GET /settings/users", admin(s.users))
	mux.Handle("POST /settings/users", admin(s.userCreate))
	mux.Handle("POST /settings/users/{id}/role", admin(s.userRole))
	mux.Handle("POST /settings/users/{id}/status", admin(s.userStatus))
	mux.Handle("POST /settings/users/{id}/password", admin(s.userPassword))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.renderError(w, r, http.StatusNotFound, "Page not found", "That page does not exist.")
	})

	var h http.Handler = mux
	h = s.setupGate(h)
	h = s.loadSession(h)
	h = s.csrf(h)
	h = s.securityHeaders(h)
	h = s.logRequests(h)
	h = s.recoverPanics(h)
	return h
}

func cacheStatic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.opt.Store.Ping(ctx); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"unavailable"}`))
		return
	}
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}
