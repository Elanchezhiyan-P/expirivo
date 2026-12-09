package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/rdap"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
	"github.com/Elanchezhiyan-P/expirivo/internal/tlsprobe"
)

const maxTargets = 200

// targetKind describes one kind of admin-managed lookup target (a TLS endpoint
// or a domain for RDAP). The same handlers and template serve both.
type targetKind struct {
	Kind        string
	Source      string
	Path        string // base URL path, e.g. /settings/probes
	Nav         string
	Title       string
	Blurb       string
	Notice      string
	Label       string
	Placeholder string
	Empty       string
	validate    func(string) error
	normalize   func(string) string
}

var (
	tlsKind = targetKind{
		Kind: model.TargetTLS, Source: model.SourceTLSProbe, Path: "/settings/probes", Nav: "probes",
		Title:       "TLS probe targets",
		Blurb:       "Expirivo connects to these TLS endpoints, reads the leaf certificate expiry date and keeps an item up to date for each. Items created this way are read-only. Probes run about once an hour.",
		Notice:      "Probes connect to the hosts you list from the Expirivo server. Only administrators can manage them, and private, loopback and link-local addresses are blocked unless the operator allows them.",
		Label:       "Host and port",
		Placeholder: "example.com:443",
		Empty:       "Add a host and port, for example example.com:443.",
		validate:    tlsprobe.ValidateTarget,
		normalize:   strings.ToLower,
	}
	rdapKind = targetKind{
		Kind: model.TargetRDAP, Source: model.SourceRDAP, Path: "/settings/domains", Nav: "domains",
		Title:       "Domains (RDAP)",
		Blurb:       "Expirivo asks the registry (through RDAP) when each domain registration expires and keeps an item up to date for it. Items created this way are read-only. Domains are checked a few times a day. Some country-code registries do not offer RDAP; the result column says so.",
		Notice:      "Lookups go to registry servers published by IANA, not to addresses you enter. Only administrators can manage this list.",
		Label:       "Domain name",
		Placeholder: "example.com",
		Empty:       "Add a domain name, for example example.com.",
		validate:    rdap.ValidateDomain,
		normalize:   func(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") },
	}
)

type targetForm struct {
	Value, Owner, Tags string
	Errors             map[string]string
}

type targetsData struct {
	K       targetKind
	Targets []*model.Target
	Form    *targetForm
}

func (s *Server) targetsView(w http.ResponseWriter, r *http.Request, k targetKind, status int, f *targetForm) {
	ts, err := s.opt.Store.ListTargets(r.Context(), k.Kind)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not load targets", "The database could not be read.")
		return
	}
	if f == nil {
		f = &targetForm{Errors: map[string]string{}}
	}
	s.render(w, r, status, "probes", s.page(r, k.Title, "settings", &targetsData{K: k, Targets: ts, Form: f}))
}

// refreshAsync runs a source in the background so the request returns at once.
func (s *Server) refreshAsync(name string) {
	if s.opt.RefreshSource == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := s.opt.RefreshSource(ctx, name); err != nil {
			s.opt.Log.Warn("background refresh failed", "source", name, "err", err)
		}
	}()
}

func (s *Server) targetList(k targetKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.targetsView(w, r, k, http.StatusOK, nil) }
}

func (s *Server) targetCreate(k targetKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f := &targetForm{
			Value: strings.TrimSpace(r.PostFormValue("value")), Owner: strings.TrimSpace(r.PostFormValue("owner")),
			Tags: r.PostFormValue("tags"), Errors: map[string]string{},
		}
		value := k.normalize(f.Value)
		if err := k.validate(value); err != nil {
			f.Errors["value"] = err.Error()
		}
		if len(f.Owner) > 100 {
			f.Errors["owner"] = "Use at most 100 characters."
		}
		if n, err := s.opt.Store.CountTargets(r.Context(), k.Kind); err == nil && n >= maxTargets {
			f.Errors["value"] = "The limit of 200 targets is reached."
		}
		if len(f.Errors) > 0 {
			s.targetsView(w, r, k, http.StatusUnprocessableEntity, f)
			return
		}
		t := &model.Target{Kind: k.Kind, Value: value, Owner: f.Owner, Tags: store.NormalizeTags(strings.Split(f.Tags, ","))}
		if err := s.opt.Store.CreateTarget(r.Context(), t); err != nil {
			if errors.Is(err, store.ErrConflict) {
				f.Errors["value"] = "This target already exists."
				s.targetsView(w, r, k, http.StatusUnprocessableEntity, f)
				return
			}
			s.renderError(w, r, http.StatusInternalServerError, "Could not save", "The target could not be saved.")
			return
		}
		s.refreshAsync(k.Source)
		s.redirect(w, r, k.Path+"?ok=probe")
	}
}

func (s *Server) targetDelete(k targetKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := itemID(r)
		if !ok {
			s.renderError(w, r, http.StatusNotFound, "Target not found", "That target does not exist.")
			return
		}
		if err := s.opt.Store.DeleteTarget(r.Context(), id); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusInternalServerError, "Could not delete", "The target could not be removed.")
			return
		}
		s.refreshAsync(k.Source)
		s.redirect(w, r, k.Path+"?ok=probedel")
	}
}

func (s *Server) targetRefresh(k targetKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.refreshAsync(k.Source)
		s.redirect(w, r, k.Path+"?ok=probe")
	}
}
