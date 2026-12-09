package web

import (
	"net/http"
	"strings"

	"github.com/Elanchezhiyan-P/expirivo/internal/auth"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
)

type tokensData struct {
	Tokens []*store.APIToken
	// NewToken is shown exactly once, right after creation.
	NewToken string
	NewName  string
	Name     string
	Scope    string
	Errors   map[string]string
}

func (s *Server) tokensView(w http.ResponseWriter, r *http.Request, status int, d *tokensData) {
	list, err := s.opt.Store.ListAPITokens(r.Context())
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not load tokens", "The database could not be read.")
		return
	}
	d.Tokens = list
	if d.Errors == nil {
		d.Errors = map[string]string{}
	}
	if d.Scope == "" {
		d.Scope = store.ScopeRead
	}
	s.render(w, r, status, "tokens", s.page(r, "API tokens", "settings", d))
}

func (s *Server) tokens(w http.ResponseWriter, r *http.Request) {
	s.tokensView(w, r, http.StatusOK, &tokensData{})
}

func (s *Server) tokenCreate(w http.ResponseWriter, r *http.Request) {
	d := &tokensData{Name: strings.TrimSpace(r.PostFormValue("name")), Scope: r.PostFormValue("scope"), Errors: map[string]string{}}
	if d.Name == "" || len(d.Name) > 80 {
		d.Errors["name"] = "Enter a name of up to 80 characters, for example the system that will use it."
	}
	if d.Scope != store.ScopeRead && d.Scope != store.ScopeWrite {
		d.Errors["scope"] = "Choose a scope."
	}
	if len(d.Errors) > 0 {
		s.tokensView(w, r, http.StatusUnprocessableEntity, d)
		return
	}
	raw, _, err := auth.NewToken()
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not create token", "Random number generation failed.")
		return
	}
	token := TokenPrefix + raw
	if _, err := s.opt.Store.CreateAPIToken(r.Context(), d.Name, auth.HashToken(token), d.Scope, userFrom(r.Context()).ID); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not create token", "The token could not be saved.")
		return
	}
	s.tokensView(w, r, http.StatusOK, &tokensData{NewToken: token, NewName: d.Name})
}

func (s *Server) tokenDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Token not found", "That token does not exist.")
		return
	}
	_ = s.opt.Store.DeleteAPIToken(r.Context(), id)
	s.redirect(w, r, "/settings/tokens?ok=tokendel")
}
