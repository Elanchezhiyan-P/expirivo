package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/auth"
	"github.com/Elanchezhiyan-P/expirivo/internal/engine"
	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
)

// TokenPrefix marks Expirivo API tokens so they are easy to spot in leaks.
const TokenPrefix = "exp_"

var externalIDRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,100}$`)

func apiError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func apiJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// apiHandler returns the /api/v1 routes. They use bearer tokens only: cookies
// and sessions are ignored, so CSRF does not apply.
func (s *Server) apiHandler() http.Handler {
	mux := http.NewServeMux()
	read := func(h http.HandlerFunc) http.Handler { return s.apiAuth(store.ScopeRead, h) }
	write := func(h http.HandlerFunc) http.Handler { return s.apiAuth(store.ScopeWrite, h) }
	mux.Handle("GET /api/v1/summary", read(s.apiSummary))
	mux.Handle("GET /api/v1/items", read(s.apiItems))
	mux.Handle("GET /api/v1/items/{id}", read(s.apiItem))
	mux.Handle("PUT /api/v1/items/{external_id}", write(s.apiPutItem))
	mux.Handle("DELETE /api/v1/items/{external_id}", write(s.apiDeleteItem))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		apiError(w, http.StatusNotFound, "unknown endpoint")
	})
	return mux
}

// apiAuth checks the bearer token and its scope. A write token may also read.
func (s *Server) apiAuth(scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := "api:" + s.clientIP(r)
		if blocked, wait := s.apiLimiter.Blocked(ip); blocked {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			apiError(w, http.StatusTooManyRequests, "too many failed authentication attempts")
			return
		}
		h := r.Header.Get("Authorization")
		token := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		if !strings.HasPrefix(h, "Bearer ") || !strings.HasPrefix(token, TokenPrefix) {
			s.apiLimiter.Fail(ip)
			w.Header().Set("WWW-Authenticate", `Bearer realm="expirivo"`)
			apiError(w, http.StatusUnauthorized, "missing or malformed bearer token")
			return
		}
		hash := auth.HashToken(token)
		t, err := s.opt.Store.GetAPITokenByHash(r.Context(), hash)
		if err != nil || !auth.EqualHash(t.TokenHash, hash) {
			s.apiLimiter.Fail(ip)
			w.Header().Set("WWW-Authenticate", `Bearer realm="expirivo", error="invalid_token"`)
			apiError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		if scope == store.ScopeWrite && t.Scope != store.ScopeWrite {
			apiError(w, http.StatusForbidden, "this token is read-only")
			return
		}
		_ = s.opt.Store.TouchAPIToken(r.Context(), t.ID)
		next.ServeHTTP(w, r)
	})
}

type apiItemJSON struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Owner       string   `json:"owner"`
	Tags        []string `json:"tags"`
	ExpiresOn   string   `json:"expires_on"`
	DaysLeft    int      `json:"days_left"`
	Status      string   `json:"status"`
	Source      string   `json:"source"`
	ExternalID  string   `json:"external_id,omitempty"`
	Notes       string   `json:"notes"`
	RenewalLink string   `json:"renewal_link"`
	Thresholds  []int    `json:"thresholds"`
	CreatedAt   string   `json:"created_at"`
	UpdatedAt   string   `json:"updated_at"`
}

func (s *Server) toAPI(it *model.Item, today time.Time) apiItemJSON {
	d := engine.DaysUntil(it.ExpiryDate, today)
	tags, thr := it.Tags, it.Thresholds
	if tags == nil {
		tags = []string{}
	}
	if thr == nil {
		thr = []int{}
	}
	return apiItemJSON{
		ID: it.ID, Name: it.Name, Type: it.Type, Owner: it.Owner, Tags: tags,
		ExpiresOn: it.ExpiryDate.Format(model.DateLayout), DaysLeft: d, Status: string(engine.StatusForDays(d)),
		Source: it.Source, ExternalID: it.ExternalID, Notes: it.Notes, RenewalLink: it.RenewalLink,
		Thresholds: thr, CreatedAt: it.CreatedAt.Format(time.RFC3339), UpdatedAt: it.UpdatedAt.Format(time.RFC3339),
	}
}

func (s *Server) apiSummary(w http.ResponseWriter, r *http.Request) {
	today := s.today()
	counts, err := s.opt.Store.StatusCounts(r.Context(), today)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "database error")
		return
	}
	total := 0
	out := map[string]any{"date": today.Format(model.DateLayout)}
	for _, st := range engine.Statuses {
		out[string(st)] = counts[st]
		total += counts[st]
	}
	out["total"] = total
	apiJSON(w, http.StatusOK, out)
}

func listFilterFrom(q url.Values, today time.Time) store.ListFilter {
	f := store.ListFilter{
		Q: strings.TrimSpace(q.Get("q")), Type: q.Get("type"), Tag: q.Get("tag"), Owner: q.Get("owner"),
		Sort: q.Get("sort"), Today: today,
	}
	if !model.ValidType(f.Type) {
		f.Type = ""
	}
	for _, st := range engine.Statuses {
		if string(st) == q.Get("status") {
			f.Status = st
		}
	}
	switch f.Sort {
	case "expiry", "-expiry", "name", "-name":
	default:
		f.Sort = "expiry"
	}
	return f
}

func (s *Server) apiItems(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	today := s.today()
	f := listFilterFrom(q, today)
	f.Page, _ = strconv.Atoi(q.Get("page"))
	if f.Page < 1 {
		f.Page = 1
	}
	f.PageSize, _ = strconv.Atoi(q.Get("per_page"))
	if f.PageSize < 1 {
		f.PageSize = 50
	}
	if f.PageSize > 100 {
		f.PageSize = 100
	}
	items, total, err := s.opt.Store.ListItems(r.Context(), f)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "database error")
		return
	}
	out := make([]apiItemJSON, len(items))
	for i, it := range items {
		out[i] = s.toAPI(it, today)
	}
	apiJSON(w, http.StatusOK, map[string]any{"items": out, "total": total, "page": f.Page, "per_page": f.PageSize})
}

func (s *Server) apiItem(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		apiError(w, http.StatusBadRequest, "id must be a positive integer")
		return
	}
	it, err := s.opt.Store.GetItem(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusNotFound, "item not found")
			return
		}
		apiError(w, http.StatusInternalServerError, "database error")
		return
	}
	apiJSON(w, http.StatusOK, s.toAPI(it, s.today()))
}

type apiItemInput struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Owner       string   `json:"owner"`
	Tags        []string `json:"tags"`
	ExpiresOn   string   `json:"expires_on"`
	Notes       string   `json:"notes"`
	RenewalLink string   `json:"renewal_link"`
	Thresholds  []int    `json:"thresholds"`
}

func (in apiItemInput) validate() (model.Discovered, string) {
	d := model.Discovered{Name: strings.TrimSpace(in.Name), Type: in.Type, Owner: strings.TrimSpace(in.Owner),
		Notes: strings.TrimSpace(in.Notes), RenewalLink: strings.TrimSpace(in.RenewalLink)}
	switch {
	case d.Name == "" || len(d.Name) > 200:
		return d, "name is required (max 200 characters)"
	case !model.ValidType(d.Type):
		return d, "type must be one of " + strings.Join(model.ItemTypes, ", ")
	case len(d.Owner) > 100:
		return d, "owner is too long (max 100 characters)"
	case len(d.Notes) > 2000:
		return d, "notes are too long (max 2000 characters)"
	}
	exp, err := time.Parse(model.DateLayout, in.ExpiresOn)
	if err != nil || exp.Year() < 2000 || exp.Year() > 2200 {
		return d, "expires_on must be a date as YYYY-MM-DD"
	}
	d.ExpiryDate = exp
	if d.RenewalLink != "" {
		if u, err := url.Parse(d.RenewalLink); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(d.RenewalLink) > 500 {
			return d, "renewal_link must be an http(s) URL (max 500 characters)"
		}
	}
	d.Tags = store.NormalizeTags(in.Tags)
	if len(d.Tags) > 20 {
		return d, "at most 20 tags"
	}
	for _, t := range d.Tags {
		if len(t) > 40 {
			return d, "tags can have at most 40 characters"
		}
	}
	for _, t := range in.Thresholds {
		if t < 1 || t > 365 {
			return d, "thresholds must be whole days between 1 and 365"
		}
	}
	d.Thresholds, _ = model.ParseThresholds(model.FormatThresholds(in.Thresholds))
	return d, ""
}

// apiPutItem creates or updates (idempotently) the API-managed item with the
// given external id.
func (s *Server) apiPutItem(w http.ResponseWriter, r *http.Request) {
	ext := r.PathValue("external_id")
	if !externalIDRE.MatchString(ext) {
		apiError(w, http.StatusBadRequest, "external id must be 1-100 characters from A-Z a-z 0-9 . _ : -")
		return
	}
	var in apiItemInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	d, msg := in.validate()
	if msg != "" {
		apiError(w, http.StatusUnprocessableEntity, msg)
		return
	}
	d.ExternalID = ext
	id, created, err := s.opt.Store.UpsertExternal(r.Context(), model.SourceAPI, d)
	if err != nil {
		s.opt.Log.Error("api upsert", "err", err)
		apiError(w, http.StatusInternalServerError, "database error")
		return
	}
	it, err := s.opt.Store.GetItem(r.Context(), id)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "database error")
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	apiJSON(w, status, s.toAPI(it, s.today()))
}

func (s *Server) apiDeleteItem(w http.ResponseWriter, r *http.Request) {
	ext := r.PathValue("external_id")
	it, err := s.opt.Store.GetItemByExternalID(r.Context(), model.SourceAPI, ext)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusNotFound, "no API-managed item with this external id")
			return
		}
		apiError(w, http.StatusInternalServerError, "database error")
		return
	}
	if err := s.opt.Store.DeleteItem(r.Context(), it.ID); err != nil {
		apiError(w, http.StatusInternalServerError, "database error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
