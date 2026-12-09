package web

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/engine"
	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/scheduler"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
)

const pageSize = 20

// ItemView decorates an item with its evaluated status.
type ItemView struct {
	*model.Item
	Status   engine.Status
	Days     int
	DaysText string
	// RunwayPct is the share of a 90 day runway still left (0 when expired).
	RunwayPct float64
	// DaysAbs is the absolute number of days (for "N days overdue").
	DaysAbs int
}

func daysText(d int) string {
	switch {
	case d < -1:
		return strconv.Itoa(-d) + " days ago"
	case d == -1:
		return "yesterday"
	case d == 0:
		return "today"
	case d == 1:
		return "tomorrow"
	default:
		return "in " + strconv.Itoa(d) + " days"
	}
}

func (s *Server) today() time.Time {
	return engine.Today(s.opt.Clock.Now(), s.opt.Location)
}

func (s *Server) view(it *model.Item, today time.Time) ItemView {
	d := engine.DaysUntil(it.ExpiryDate, today)
	return ItemView{Item: it, Status: engine.StatusForDays(d), Days: d, DaysText: daysText(d), RunwayPct: runwayPct(d), DaysAbs: absInt(d)}
}

func (s *Server) views(items []*model.Item, today time.Time) []ItemView {
	out := make([]ItemView, len(items))
	for i, it := range items {
		out[i] = s.view(it, today)
	}
	return out
}

// ---- dashboard ----

type statusTile struct {
	Status engine.Status
	Count  int
}

type dashboardData struct {
	Tiles []statusTile
	Next  []ItemView
	Bar   []segment
	Total int
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	today := s.today()
	counts, err := s.opt.Store.StatusCounts(r.Context(), today)
	if err != nil {
		s.opt.Log.Error("dashboard counts", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not load dashboard", "The database could not be read.")
		return
	}
	next, _, err := s.opt.Store.ListItems(r.Context(), store.ListFilter{Sort: "expiry", Page: 1, PageSize: 10, Today: today})
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not load dashboard", "The database could not be read.")
		return
	}
	d := &dashboardData{Next: s.views(next, today)}
	for _, st := range engine.Statuses {
		d.Tiles = append(d.Tiles, statusTile{st, counts[st]})
		d.Total += counts[st]
	}
	d.Bar = segments(d.Tiles, d.Total)
	s.render(w, r, http.StatusOK, "dashboard", s.page(r, "Dashboard", "dashboard", d))
}

// ---- list ----

type listData struct {
	Items    []ItemView
	Total    int
	Q        string
	Type     string
	Tag      string
	Owner    string
	Status   string
	Sort     string
	Owners   []string
	Tags     []string
	Page     int
	Pages    int
	PrevURL  string
	NextURL  string
	Filtered bool
	Types    []string
	Statuses []engine.Status
}

func (s *Server) itemList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	today := s.today()
	f := store.ListFilter{
		Q: strings.TrimSpace(q.Get("q")), Type: q.Get("type"), Tag: q.Get("tag"), Owner: q.Get("owner"),
		Status: engine.Status(q.Get("status")), Sort: q.Get("sort"), PageSize: pageSize, Today: today,
	}
	if !model.ValidType(f.Type) {
		f.Type = ""
	}
	validStatus := false
	for _, st := range engine.Statuses {
		if st == f.Status {
			validStatus = true
		}
	}
	if !validStatus {
		f.Status = ""
	}
	switch f.Sort {
	case "expiry", "-expiry", "name", "-name":
	default:
		f.Sort = "expiry"
	}
	f.Page, _ = strconv.Atoi(q.Get("page"))
	if f.Page < 1 {
		f.Page = 1
	}
	items, total, err := s.opt.Store.ListItems(r.Context(), f)
	if err != nil {
		s.opt.Log.Error("list items", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not load items", "The database could not be read.")
		return
	}
	pages := (total + pageSize - 1) / pageSize
	if pages == 0 {
		pages = 1
	}
	if f.Page > pages {
		f.Page = pages
	}
	owners, tags, err := s.opt.Store.Facets(r.Context())
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not load items", "The database could not be read.")
		return
	}
	d := &listData{
		Items: s.views(items, today), Total: total, Q: f.Q, Type: f.Type, Tag: f.Tag, Owner: f.Owner,
		Status: string(f.Status), Sort: f.Sort, Owners: owners, Tags: tags, Page: f.Page, Pages: pages,
		Filtered: f.Q != "" || f.Type != "" || f.Tag != "" || f.Owner != "" || f.Status != "",
		Types:    model.ItemTypes, Statuses: engine.Statuses,
	}
	base := url.Values{}
	for _, k := range []string{"q", "type", "tag", "owner", "status"} {
		if v := q.Get(k); v != "" {
			base.Set(k, v)
		}
	}
	base.Set("sort", f.Sort)
	// Whole URLs are built here so html/template keeps the & separators intact.
	if f.Page > 1 {
		d.PrevURL = "/items?" + queryWith(base, "page", strconv.Itoa(f.Page-1))
	}
	if f.Page < pages {
		d.NextURL = "/items?" + queryWith(base, "page", strconv.Itoa(f.Page+1))
	}
	if isHTMX(r) {
		s.fragment(w, http.StatusOK, "items", "items_table", d)
		return
	}
	s.render(w, r, http.StatusOK, "items", s.page(r, "Items", "items", d))
}

// ---- form ----

type itemForm struct {
	ID          int64
	Name        string
	Type        string
	Owner       string
	Tags        string
	ExpiryDate  string
	Notes       string
	RenewalLink string
	Thresholds  string
	Errors      map[string]string
	Types       []string
	Editing     bool
}

func newItemForm() *itemForm {
	return &itemForm{Type: model.TypeCertificate, Errors: map[string]string{}, Types: model.ItemTypes}
}

func formFromItem(it *model.Item) *itemForm {
	f := newItemForm()
	f.ID, f.Name, f.Type, f.Owner = it.ID, it.Name, it.Type, it.Owner
	f.Tags = strings.Join(it.Tags, ", ")
	f.ExpiryDate = it.ExpiryDate.Format(model.DateLayout)
	f.Notes, f.RenewalLink = it.Notes, it.RenewalLink
	f.Thresholds = model.FormatThresholds(it.Thresholds)
	f.Editing = true
	return f
}

// parse validates the request form into an item; errors are keyed by field.
func (f *itemForm) parse(r *http.Request) *model.Item {
	f.Name = strings.TrimSpace(r.PostFormValue("name"))
	f.Type = r.PostFormValue("type")
	f.Owner = strings.TrimSpace(r.PostFormValue("owner"))
	f.Tags = r.PostFormValue("tags")
	f.ExpiryDate = strings.TrimSpace(r.PostFormValue("expiry_date"))
	f.Notes = strings.TrimSpace(r.PostFormValue("notes"))
	f.RenewalLink = strings.TrimSpace(r.PostFormValue("renewal_link"))
	f.Thresholds = r.PostFormValue("thresholds")
	f.Errors = map[string]string{}
	f.Types = model.ItemTypes

	it := &model.Item{Name: f.Name, Type: f.Type, Owner: f.Owner, Notes: f.Notes, RenewalLink: f.RenewalLink}
	switch {
	case f.Name == "":
		f.Errors["name"] = "Enter a name."
	case len(f.Name) > 200:
		f.Errors["name"] = "Use at most 200 characters."
	}
	if !model.ValidType(f.Type) {
		f.Errors["type"] = "Choose a type."
	}
	if len(f.Owner) > 100 {
		f.Errors["owner"] = "Use at most 100 characters."
	}
	d, err := time.Parse(model.DateLayout, f.ExpiryDate)
	if err != nil {
		f.Errors["expiry_date"] = "Enter a date as YYYY-MM-DD."
	} else if d.Year() < 2000 || d.Year() > 2200 {
		f.Errors["expiry_date"] = "Enter a year between 2000 and 2200."
	}
	it.ExpiryDate = d
	tags := store.NormalizeTags(strings.Split(f.Tags, ","))
	if len(tags) > 20 {
		f.Errors["tags"] = "Use at most 20 tags."
	}
	for _, t := range tags {
		if len(t) > 40 {
			f.Errors["tags"] = "Each tag can have at most 40 characters."
		}
	}
	it.Tags = tags
	if len(f.Notes) > 2000 {
		f.Errors["notes"] = "Use at most 2000 characters."
	}
	if f.RenewalLink != "" {
		if u, err := url.Parse(f.RenewalLink); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(f.RenewalLink) > 500 {
			f.Errors["renewal_link"] = "Enter a full http:// or https:// URL (max 500 characters)."
		}
	}
	if thr, err := model.ParseThresholds(f.Thresholds); err != nil {
		f.Errors["thresholds"] = err.Error()
	} else {
		it.Thresholds = thr
	}
	return it
}

func (s *Server) itemNew(w http.ResponseWriter, r *http.Request) {
	if isHTMX(r) {
		s.modal(w, r, "item_form", "item_form_modal", newItemForm())
		return
	}
	s.render(w, r, http.StatusOK, "item_form", s.page(r, "New item", "items", newItemForm()))
}

func (s *Server) renderForm(w http.ResponseWriter, r *http.Request, status int, title string, f *itemForm) {
	if isHTMX(r) {
		s.fragment(w, status, "item_form", "item_form", &Page{CSRF: csrfFrom(r.Context()), Data: f})
		return
	}
	s.render(w, r, status, "item_form", s.page(r, title, "items", f))
}

func (s *Server) itemCreate(w http.ResponseWriter, r *http.Request) {
	f := newItemForm()
	it := f.parse(r)
	if len(f.Errors) > 0 {
		s.renderForm(w, r, http.StatusUnprocessableEntity, "New item", f)
		return
	}
	it.Source = model.SourceUI
	if err := s.opt.Store.CreateItem(r.Context(), it); err != nil {
		s.opt.Log.Error("create item", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not save", "The item could not be saved.")
		return
	}
	s.redirect(w, r, "/items/"+strconv.FormatInt(it.ID, 10)+"?ok=created")
}

func itemID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func (s *Server) loadItem(w http.ResponseWriter, r *http.Request) (*model.Item, bool) {
	id, ok := itemID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Item not found", "That item does not exist.")
		return nil, false
	}
	it, err := s.opt.Store.GetItem(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "Item not found", "That item does not exist.")
		} else {
			s.opt.Log.Error("get item", "err", err)
			s.renderError(w, r, http.StatusInternalServerError, "Could not load item", "The database could not be read.")
		}
		return nil, false
	}
	return it, true
}

func (s *Server) itemEdit(w http.ResponseWriter, r *http.Request) {
	it, ok := s.loadItem(w, r)
	if !ok {
		return
	}
	if it.Source != model.SourceUI {
		s.renderError(w, r, http.StatusForbidden, "Read-only item", "This item is managed by "+it.Source+" and cannot be edited here.")
		return
	}
	if isHTMX(r) {
		s.modal(w, r, "item_form", "item_form_modal", formFromItem(it))
		return
	}
	s.render(w, r, http.StatusOK, "item_form", s.page(r, "Edit "+it.Name, "items", formFromItem(it)))
}

func (s *Server) itemUpdate(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadItem(w, r)
	if !ok {
		return
	}
	if cur.Source != model.SourceUI {
		s.renderError(w, r, http.StatusForbidden, "Read-only item", "This item is managed by "+cur.Source+" and cannot be edited here.")
		return
	}
	f := newItemForm()
	f.Editing, f.ID = true, cur.ID
	it := f.parse(r)
	if len(f.Errors) > 0 {
		s.renderForm(w, r, http.StatusUnprocessableEntity, "Edit "+cur.Name, f)
		return
	}
	it.ID = cur.ID
	if err := s.opt.Store.UpdateItem(r.Context(), it); err != nil {
		s.opt.Log.Error("update item", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not save", "The item could not be saved.")
		return
	}
	s.redirect(w, r, "/items/"+strconv.FormatInt(it.ID, 10)+"?ok=saved")
}

// ---- detail and delete ----

type detailData struct {
	Item       ItemView
	Thresholds []int
	Custom     bool
	Alerts     []*model.Alert
	ReadOnly   bool
}

func (s *Server) itemDetail(w http.ResponseWriter, r *http.Request) {
	it, ok := s.loadItem(w, r)
	if !ok {
		return
	}
	alerts, err := s.opt.Store.ListAlerts(r.Context(), it.ID)
	if err != nil {
		s.opt.Log.Error("list alerts", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not load item", "The database could not be read.")
		return
	}
	defaults := scheduler.DefaultThresholds(r.Context(), s.opt.Store)
	d := &detailData{
		Item: s.view(it, s.today()), Thresholds: engine.EffectiveThresholds(it.Thresholds, defaults),
		Custom: len(it.Thresholds) > 0, Alerts: alerts, ReadOnly: it.Source != model.SourceUI,
	}
	s.render(w, r, http.StatusOK, "item_detail", s.page(r, it.Name, "items", d))
}

func (s *Server) itemDeleteConfirm(w http.ResponseWriter, r *http.Request) {
	it, ok := s.loadItem(w, r)
	if !ok {
		return
	}
	if it.Source != model.SourceUI {
		s.renderError(w, r, http.StatusForbidden, "Read-only item", "This item is managed by "+it.Source+" and cannot be deleted here.")
		return
	}
	if isHTMX(r) {
		s.modal(w, r, "item_delete", "item_delete_modal", it)
		return
	}
	s.render(w, r, http.StatusOK, "item_delete", s.page(r, "Delete "+it.Name, "items", it))
}

func (s *Server) itemDelete(w http.ResponseWriter, r *http.Request) {
	it, ok := s.loadItem(w, r)
	if !ok {
		return
	}
	if it.Source != model.SourceUI {
		s.renderError(w, r, http.StatusForbidden, "Read-only item", "This item is managed by "+it.Source+" and cannot be deleted here.")
		return
	}
	if err := s.opt.Store.DeleteItem(r.Context(), it.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "Item not found", "That item does not exist.")
			return
		}
		s.renderError(w, r, http.StatusInternalServerError, "Could not delete", "The item could not be deleted.")
		return
	}
	s.redirect(w, r, "/items?ok=deleted")
}

const runwayDays = 90

// runwayPct maps days left onto a 0-100 scale over a 90 day runway.
func runwayPct(days int) float64 {
	if days <= 0 {
		return 0
	}
	if days >= runwayDays {
		return 100
	}
	return float64(days) * 100 / runwayDays
}

// segment is one part of the dashboard distribution bar.
type segment struct {
	Status engine.Status
	X, W   float64
}

func segments(tiles []statusTile, total int) []segment {
	if total == 0 {
		return nil
	}
	var out []segment
	x := 0.0
	for _, t := range tiles {
		if t.Count == 0 {
			continue
		}
		w := float64(t.Count) * 100 / float64(total)
		out = append(out, segment{t.Status, x, w})
		x += w
	}
	return out
}

func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
