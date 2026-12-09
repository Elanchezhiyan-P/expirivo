package web

import (
	"errors"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"

	"github.com/Elanchezhiyan-P/expirivo/internal/auth"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
)

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{3,64}$`)

type accountForm struct {
	Username string
	Email    string
	Errors   map[string]string
}

func validateAccount(username, email, password, confirm string, needPassword bool) map[string]string {
	errs := map[string]string{}
	if !usernameRE.MatchString(username) {
		errs["username"] = "Use 3-64 letters, digits, dot, dash or underscore."
	}
	if email != "" {
		if _, err := mail.ParseAddress(email); err != nil || len(email) > 254 {
			errs["email"] = "Enter a valid email address or leave it empty."
		}
	}
	if needPassword || password != "" {
		switch {
		case len(password) < auth.MinPasswordLen:
			errs["password"] = "Use at least 12 characters."
		case len(password) > auth.MaxPasswordLen:
			errs["password"] = "Use at most 128 characters."
		case password != confirm:
			errs["confirm"] = "The passwords do not match."
		}
	}
	return errs
}

func (s *Server) setupForm(w http.ResponseWriter, r *http.Request) {
	if s.setupAlreadyDone(r) {
		s.redirect(w, r, "/login")
		return
	}
	s.render(w, r, http.StatusOK, "setup", s.page(r, "Set up Expirivo", "", &accountForm{Errors: map[string]string{}}))
}

func (s *Server) setupAlreadyDone(r *http.Request) bool {
	if s.setupDone.Load() {
		return true
	}
	n, err := s.opt.Store.CountUsers(r.Context())
	if err == nil && n > 0 {
		s.setupDone.Store(true)
		return true
	}
	return false
}

func (s *Server) setupSubmit(w http.ResponseWriter, r *http.Request) {
	if s.setupAlreadyDone(r) {
		s.renderError(w, r, http.StatusForbidden, "Setup already completed", "An administrator account already exists.")
		return
	}
	f := &accountForm{Username: strings.TrimSpace(r.PostFormValue("username")), Email: strings.TrimSpace(r.PostFormValue("email"))}
	pw, confirm := r.PostFormValue("password"), r.PostFormValue("confirm")
	f.Errors = validateAccount(f.Username, f.Email, pw, confirm, true)
	if len(f.Errors) > 0 {
		s.render(w, r, http.StatusUnprocessableEntity, "setup", s.page(r, "Set up Expirivo", "", f))
		return
	}
	hash, err := s.opt.Hasher.Hash(r.Context(), pw)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not create account", "Password hashing failed.")
		return
	}
	if _, err := s.opt.Store.CreateFirstAdmin(r.Context(), f.Username, f.Email, hash); err != nil {
		if errors.Is(err, store.ErrConflict) {
			s.renderError(w, r, http.StatusForbidden, "Setup already completed", "An administrator account already exists.")
			return
		}
		s.opt.Log.Error("create admin", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not create account", "The database rejected the request.")
		return
	}
	s.setupDone.Store(true)
	s.redirect(w, r, "/login")
}

type loginForm struct {
	Username string
	Error    string
}

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	if userFrom(r.Context()) != nil {
		s.redirect(w, r, "/")
		return
	}
	s.render(w, r, http.StatusOK, "login", s.page(r, "Sign in", "", &loginForm{}))
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	ipKey := "ip:" + s.clientIP(r)
	userKey := "user:" + strings.ToLower(username)

	for _, k := range []string{ipKey, userKey} {
		if blocked, wait := s.limiter.Blocked(k); blocked {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			s.render(w, r, http.StatusTooManyRequests, "login", s.page(r, "Sign in", "",
				&loginForm{Username: username, Error: "Too many failed attempts. Try again in a few minutes."}))
			return
		}
	}
	fail := func() {
		s.limiter.Fail(ipKey)
		s.limiter.Fail(userKey)
		s.render(w, r, http.StatusUnauthorized, "login", s.page(r, "Sign in", "",
			&loginForm{Username: username, Error: "Invalid username or password."}))
	}

	u, err := s.opt.Store.GetUserByUsername(r.Context(), username)
	if err != nil || u.Disabled {
		s.opt.Hasher.DummyVerify(r.Context(), password)
		fail()
		return
	}
	ok, rehash, err := s.opt.Hasher.Verify(r.Context(), password, u.PasswordHash)
	if err != nil || !ok {
		fail()
		return
	}
	if rehash {
		if h, err := s.opt.Hasher.Hash(r.Context(), password); err == nil {
			_ = s.opt.Store.UpdatePasswordHash(r.Context(), u.ID, h)
		}
	}
	token, hash, err := auth.NewToken()
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Sign in failed", "Could not create a session.")
		return
	}
	if err := s.opt.Store.CreateSession(r.Context(), hash, u.ID, s.opt.SessionTTL); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Sign in failed", "Could not create a session.")
		return
	}
	s.limiter.Reset(ipKey)
	s.limiter.Reset(userKey)
	s.setSessionCookie(w, token)
	s.redirect(w, r, "/")
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if h, _ := r.Context().Value(keySession).(string); h != "" {
		_ = s.opt.Store.DeleteSession(r.Context(), h)
	}
	s.clearSessionCookie(w)
	s.redirect(w, r, "/login")
}
