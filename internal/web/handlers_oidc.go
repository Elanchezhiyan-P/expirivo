package web

import (
	"errors"
	"net/http"
	"net/mail"
	"regexp"
	"strings"

	"github.com/Elanchezhiyan-P/expirivo/internal/auth"
	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/oidc"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
)

const oidcCookie = "__Host-expirivo_oidc"

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func (s *Server) oidcFail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	s.clearOIDCCookie(w)
	s.render(w, r, status, "login", s.page(r, "Sign in", "", &loginForm{Error: msg}))
}

func (s *Server) clearOIDCCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: "", Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if s.opt.OIDC == nil {
		s.renderError(w, r, http.StatusNotFound, "Page not found", "Single sign-on is not configured.")
		return
	}
	key := "oidc:" + s.clientIP(r)
	if blocked, _ := s.oidcLimiter.Blocked(key); blocked {
		s.oidcFail(w, r, http.StatusTooManyRequests, "Too many sign-in attempts. Try again in a minute.")
		return
	}
	s.oidcLimiter.Fail(key) // counts every start; the limit is generous
	authURL, state, err := s.opt.OIDC.Start(r.Context())
	if err != nil {
		s.opt.Log.Error("oidc start", "err", err)
		s.oidcFail(w, r, http.StatusBadGateway, "Single sign-on is unavailable right now.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: state, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, MaxAge: 600})
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.opt.OIDC == nil {
		s.renderError(w, r, http.StatusNotFound, "Page not found", "Single sign-on is not configured.")
		return
	}
	q := r.URL.Query()
	state := q.Get("state")
	c, err := r.Cookie(oidcCookie)
	if err != nil || !auth.EqualToken(state, c.Value) {
		s.oidcFail(w, r, http.StatusBadRequest, "Sign-in session not recognised. Start again.")
		return
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		s.oidcFail(w, r, http.StatusUnauthorized, "Single sign-on was cancelled or refused.")
		return
	}
	claims, err := s.opt.OIDC.Finish(r.Context(), state, q.Get("code"))
	if err != nil {
		s.opt.Log.Warn("oidc callback", "err", err)
		s.oidcFail(w, r, http.StatusUnauthorized, "Single sign-on could not be verified.")
		return
	}
	u, msg := s.resolveOIDCUser(r, claims)
	if u == nil {
		s.oidcFail(w, r, http.StatusForbidden, msg)
		return
	}
	s.clearOIDCCookie(w)
	if err := s.startSession(w, r, u); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Sign in failed", "Could not create a session.")
		return
	}
	s.redirect(w, r, "/")
}

// resolveOIDCUser maps verified claims to a local user. Order: an existing
// link; a link to the single local user with the same verified email; a new
// user when auto-create is enabled. Otherwise login is refused.
func (s *Server) resolveOIDCUser(r *http.Request, cl *oidc.Claims) (*model.User, string) {
	ctx := r.Context()
	refused := "No Expirivo account is linked to this identity. Ask an administrator for access."
	u, err := s.opt.Store.GetUserByIdentity(ctx, cl.Issuer, cl.Subject)
	if err == nil {
		if u.Disabled {
			return nil, "This account is disabled."
		}
		return u, ""
	}
	if !errors.Is(err, store.ErrNotFound) {
		s.opt.Log.Error("oidc identity lookup", "err", err)
		return nil, "Sign in failed."
	}
	if cl.EmailVerified && cl.Email != "" {
		if lu, err := s.opt.Store.GetUserByUniqueEmail(ctx, cl.Email); err == nil {
			if lu.Disabled {
				return nil, "This account is disabled."
			}
			if err := s.opt.Store.LinkIdentity(ctx, cl.Issuer, cl.Subject, lu.ID); err != nil && !errors.Is(err, store.ErrConflict) {
				s.opt.Log.Error("oidc link", "err", err)
				return nil, "Sign in failed."
			}
			return lu, ""
		}
	}
	if !s.opt.OIDCAutoCreate {
		return nil, refused
	}
	nu, err := s.opt.Store.CreateOIDCUser(ctx, deriveUsername(cl), cl.Email, model.RoleUser, cl.Issuer, cl.Subject)
	if err != nil {
		s.opt.Log.Error("oidc create user", "err", err)
		return nil, "Sign in failed."
	}
	return nu, ""
}

func deriveUsername(cl *oidc.Claims) string {
	base := cl.Username
	if base == "" && cl.Email != "" {
		if a, err := mail.ParseAddress(cl.Email); err == nil {
			base = strings.SplitN(a.Address, "@", 2)[0]
		}
	}
	base = strings.Trim(unsafeName.ReplaceAllString(base, "-"), "-.")
	if len(base) > 60 {
		base = base[:60]
	}
	if len(base) < 3 {
		base = "user-" + base
	}
	return base
}

// startSession creates a session for u and sets the cookie.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *model.User) error {
	token, hash, err := auth.NewToken()
	if err != nil {
		return err
	}
	if err := s.opt.Store.CreateSession(r.Context(), hash, u.ID, s.opt.SessionTTL); err != nil {
		return err
	}
	s.setSessionCookie(w, token)
	return nil
}
