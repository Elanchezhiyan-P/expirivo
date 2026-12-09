package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/notify"
	"github.com/Elanchezhiyan-P/expirivo/internal/scheduler"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
)

// ---- settings overview ----

type settingsData struct {
	Thresholds    string
	ThresholdsErr string
	Channels      []*model.Channel
}

func (s *Server) settingsView(w http.ResponseWriter, r *http.Request, status int, d *settingsData) {
	chans, err := s.opt.Store.ListChannels(r.Context(), false)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not load settings", "The database could not be read.")
		return
	}
	d.Channels = chans
	s.render(w, r, status, "settings", s.page(r, "Settings", "settings", d))
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	th := model.FormatThresholds(scheduler.DefaultThresholds(r.Context(), s.opt.Store))
	s.settingsView(w, r, http.StatusOK, &settingsData{Thresholds: th})
}

func (s *Server) settingsThresholds(w http.ResponseWriter, r *http.Request) {
	raw := r.PostFormValue("thresholds")
	thr, err := model.ParseThresholds(raw)
	if err == nil && len(thr) == 0 {
		err = errors.New("enter at least one threshold, for example 30,14,7,1")
	}
	if err != nil {
		s.settingsView(w, r, http.StatusUnprocessableEntity, &settingsData{Thresholds: raw, ThresholdsErr: err.Error()})
		return
	}
	if err := s.opt.Store.SetSetting(r.Context(), scheduler.SettingDefaultThresholds, model.FormatThresholds(thr)); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not save", "The setting could not be saved.")
		return
	}
	s.redirect(w, r, "/settings?ok=thr")
}

// ---- channels ----

type channelForm struct {
	ID          int64
	Kind        string
	Name        string
	Enabled     bool
	Host        string
	Port        string
	Security    string
	Username    string
	From        string
	To          string
	Password    string // never re-rendered
	WebhookURL  string // never re-rendered
	SecretSaved bool
	Errors      map[string]string
	Editing     bool
}

func newChannelForm(kind string) *channelForm {
	return &channelForm{Kind: kind, Enabled: true, Port: "587", Security: notify.SMTPStartTLS, Errors: map[string]string{}}
}

func formFromChannel(c *model.Channel) *channelForm {
	f := newChannelForm(c.Kind)
	f.ID, f.Name, f.Enabled, f.Editing = c.ID, c.Name, c.Enabled, true
	f.Host, f.Port, f.Security = c.Config["host"], c.Config["port"], c.Config["security"]
	f.Username, f.From, f.To = c.Config["username"], c.Config["from"], c.Config["to"]
	f.SecretSaved = c.SecretEnc != ""
	return f
}

func (s *Server) channelNew(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	if kind != model.ChannelSMTP && kind != model.ChannelWebhook {
		kind = model.ChannelWebhook
	}
	if isHTMX(r) {
		s.modal(w, r, "channel_form", "channel_form_modal", newChannelForm(kind))
		return
	}
	s.render(w, r, http.StatusOK, "channel_form", s.page(r, "New channel", "settings", newChannelForm(kind)))
}

func (s *Server) channelEdit(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadChannel(w, r)
	if !ok {
		return
	}
	if isHTMX(r) {
		s.modal(w, r, "channel_form", "channel_form_modal", formFromChannel(c))
		return
	}
	s.render(w, r, http.StatusOK, "channel_form", s.page(r, "Edit channel", "settings", formFromChannel(c)))
}

func (s *Server) loadChannel(w http.ResponseWriter, r *http.Request) (*model.Channel, bool) {
	id, ok := itemID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Channel not found", "That channel does not exist.")
		return nil, false
	}
	c, err := s.opt.Store.GetChannel(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "Channel not found", "That channel does not exist.")
		} else {
			s.renderError(w, r, http.StatusInternalServerError, "Could not load channel", "The database could not be read.")
		}
		return nil, false
	}
	return c, true
}

// parseChannel validates the form and returns the channel to store. When the
// secret field is left blank on edit, existing is used to keep the saved one.
func (s *Server) parseChannel(r *http.Request, f *channelForm, existing *model.Channel) *model.Channel {
	f.Name = strings.TrimSpace(r.PostFormValue("name"))
	f.Enabled = r.PostFormValue("enabled") == "on"
	f.Errors = map[string]string{}
	c := &model.Channel{Name: f.Name, Kind: f.Kind, Enabled: f.Enabled, Config: map[string]string{}}
	if f.Name == "" || len(f.Name) > 80 {
		f.Errors["name"] = "Enter a name of up to 80 characters."
	}
	secret := ""
	switch f.Kind {
	case model.ChannelWebhook:
		f.WebhookURL = strings.TrimSpace(r.PostFormValue("webhook_url"))
		secret = f.WebhookURL
		if secret == "" && existing == nil {
			f.Errors["webhook_url"] = "Enter the webhook URL."
		} else if secret != "" {
			if err := notify.ValidateWebhookURL(secret); err != nil {
				f.Errors["webhook_url"] = err.Error()
			}
		}
	case model.ChannelSMTP:
		f.Host = strings.TrimSpace(r.PostFormValue("host"))
		f.Port = strings.TrimSpace(r.PostFormValue("port"))
		f.Security = r.PostFormValue("security")
		f.Username = strings.TrimSpace(r.PostFormValue("username"))
		f.From = strings.TrimSpace(r.PostFormValue("from"))
		f.To = strings.TrimSpace(r.PostFormValue("to"))
		secret = r.PostFormValue("password")
		if f.Host == "" {
			f.Errors["host"] = "Enter the SMTP host."
		}
		if p, err := strconv.Atoi(f.Port); err != nil || p < 1 || p > 65535 {
			f.Errors["port"] = "Enter a port between 1 and 65535."
		}
		switch f.Security {
		case notify.SMTPStartTLS, notify.SMTPTLS, notify.SMTPNone:
		default:
			f.Errors["security"] = "Choose a connection security mode."
		}
		if f.Username != "" && f.Security == notify.SMTPNone {
			f.Errors["security"] = "Credentials cannot be sent without TLS."
		}
		if _, err := notify.ParseAddresses(f.From); err != nil {
			f.Errors["from"] = "Enter a valid sender address."
		}
		if _, err := notify.ParseAddresses(f.To); err != nil {
			f.Errors["to"] = err.Error()
		}
		c.Config = map[string]string{"host": f.Host, "port": f.Port, "security": f.Security,
			"username": f.Username, "from": f.From, "to": f.To}
	}
	if len(f.Errors) > 0 {
		return c
	}
	switch {
	case secret != "":
		sealed, err := s.opt.Box.Seal(secret)
		if err != nil {
			f.Errors["name"] = "Could not encrypt the secret."
			return c
		}
		c.SecretEnc = sealed
	case existing != nil:
		c.SecretEnc = existing.SecretEnc
	}
	return c
}

func (s *Server) channelCreate(w http.ResponseWriter, r *http.Request) {
	kind := r.PostFormValue("kind")
	if kind != model.ChannelSMTP && kind != model.ChannelWebhook {
		s.renderError(w, r, http.StatusBadRequest, "Bad request", "Unknown channel kind.")
		return
	}
	f := newChannelForm(kind)
	c := s.parseChannel(r, f, nil)
	if len(f.Errors) == 0 {
		if err := s.opt.Store.CreateChannel(r.Context(), c); err != nil {
			if errors.Is(err, store.ErrConflict) {
				f.Errors["name"] = "A channel with this name already exists."
			} else {
				s.renderError(w, r, http.StatusInternalServerError, "Could not save", "The channel could not be saved.")
				return
			}
		}
	}
	if len(f.Errors) > 0 {
		s.channelFormError(w, r, "New channel", f)
		return
	}
	s.redirect(w, r, "/settings?ok=channel")
}

func (s *Server) channelUpdate(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadChannel(w, r)
	if !ok {
		return
	}
	f := newChannelForm(cur.Kind)
	f.ID, f.Editing, f.SecretSaved = cur.ID, true, cur.SecretEnc != ""
	c := s.parseChannel(r, f, cur)
	if len(f.Errors) == 0 {
		c.ID = cur.ID
		if err := s.opt.Store.UpdateChannel(r.Context(), c); err != nil {
			if errors.Is(err, store.ErrConflict) {
				f.Errors["name"] = "A channel with this name already exists."
			} else {
				s.renderError(w, r, http.StatusInternalServerError, "Could not save", "The channel could not be saved.")
				return
			}
		}
	}
	if len(f.Errors) > 0 {
		s.channelFormError(w, r, "Edit channel", f)
		return
	}
	s.redirect(w, r, "/settings?ok=channel")
}

func (s *Server) channelDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Channel not found", "That channel does not exist.")
		return
	}
	if err := s.opt.Store.DeleteChannel(r.Context(), id); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusInternalServerError, "Could not delete", "The channel could not be deleted.")
		return
	}
	s.redirect(w, r, "/settings?ok=chdel")
}

type testResult struct {
	OK      bool
	Message string
}

// channelTest sends a test message and returns an inline result fragment.
func (s *Server) channelTest(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadChannel(w, r)
	if !ok {
		return
	}
	res := s.sendTest(r.Context(), c)
	if isHTMX(r) {
		s.fragment(w, http.StatusOK, "settings", "test_result", res)
		return
	}
	s.renderError(w, r, http.StatusOK, "Test result", res.Message)
}

func (s *Server) sendTest(ctx context.Context, c *model.Channel) testResult {
	n, err := notify.Build(c, s.opt.Box, s.opt.Notify)
	if err != nil {
		return testResult{Message: "Cannot build channel: " + err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	err = n.Send(ctx, notify.Message{
		Subject: "[Expirivo] Test notification",
		Body:    "This is a test message from Expirivo. If you can read it, this channel works.",
		Test:    true, ItemName: "Test item", DaysLeft: 30, Threshold: 30,
	})
	if err != nil {
		return testResult{Message: "Test failed: " + err.Error()}
	}
	return testResult{OK: true, Message: "Test message sent."}
}

// ---- users ----

type usersData struct {
	Users  []*model.User
	Form   *accountForm
	RowErr string
}

func (s *Server) usersView(w http.ResponseWriter, r *http.Request, status int, form *accountForm, rowErr string) {
	list, err := s.opt.Store.ListUsers(r.Context())
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not load users", "The database could not be read.")
		return
	}
	if form == nil {
		form = &accountForm{Errors: map[string]string{}}
	}
	s.render(w, r, status, "users", s.page(r, "Users", "settings", &usersData{Users: list, Form: form, RowErr: rowErr}))
}

func (s *Server) users(w http.ResponseWriter, r *http.Request) {
	s.usersView(w, r, http.StatusOK, nil, "")
}

func (s *Server) userCreate(w http.ResponseWriter, r *http.Request) {
	f := &accountForm{Username: strings.TrimSpace(r.PostFormValue("username")), Email: strings.TrimSpace(r.PostFormValue("email"))}
	pw, confirm := r.PostFormValue("password"), r.PostFormValue("confirm")
	role := r.PostFormValue("role")
	f.Errors = validateAccount(f.Username, f.Email, pw, confirm, true)
	if role != model.RoleAdmin && role != model.RoleUser {
		f.Errors["role"] = "Choose a role."
	}
	if len(f.Errors) > 0 {
		s.usersView(w, r, http.StatusUnprocessableEntity, f, "")
		return
	}
	hash, err := s.opt.Hasher.Hash(r.Context(), pw)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not create user", "Password hashing failed.")
		return
	}
	if _, err := s.opt.Store.CreateUser(r.Context(), f.Username, f.Email, hash, role); err != nil {
		if errors.Is(err, store.ErrConflict) {
			f.Errors["username"] = "That username is taken."
			s.usersView(w, r, http.StatusUnprocessableEntity, f, "")
			return
		}
		s.renderError(w, r, http.StatusInternalServerError, "Could not create user", "The user could not be saved.")
		return
	}
	s.redirect(w, r, "/settings/users?ok=user")
}

// targetUser loads the user in the path and refuses actions on the caller.
func (s *Server) targetUser(w http.ResponseWriter, r *http.Request) (*model.User, bool) {
	id, ok := itemID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "User not found", "That user does not exist.")
		return nil, false
	}
	u, err := s.opt.Store.GetUser(r.Context(), id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "User not found", "That user does not exist.")
		return nil, false
	}
	return u, true
}

func (s *Server) lastAdminGuard(r *http.Request, u *model.User) bool {
	if u.Role != model.RoleAdmin || u.Disabled {
		return false
	}
	n, err := s.opt.Store.CountActiveAdmins(r.Context())
	return err != nil || n <= 1
}

func (s *Server) userRole(w http.ResponseWriter, r *http.Request) {
	u, ok := s.targetUser(w, r)
	if !ok {
		return
	}
	role := r.PostFormValue("role")
	if role != model.RoleAdmin && role != model.RoleUser {
		s.renderError(w, r, http.StatusBadRequest, "Bad request", "Unknown role.")
		return
	}
	if role != u.Role && u.Role == model.RoleAdmin && s.lastAdminGuard(r, u) {
		s.usersView(w, r, http.StatusConflict, nil, "At least one active administrator is required.")
		return
	}
	if err := s.opt.Store.SetUserRole(r.Context(), u.ID, role); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not update user", "The change could not be saved.")
		return
	}
	s.redirect(w, r, "/settings/users?ok=userupd")
}

func (s *Server) userStatus(w http.ResponseWriter, r *http.Request) {
	u, ok := s.targetUser(w, r)
	if !ok {
		return
	}
	disable := r.PostFormValue("disabled") == "1"
	if disable && s.lastAdminGuard(r, u) {
		s.usersView(w, r, http.StatusConflict, nil, "At least one active administrator is required.")
		return
	}
	if err := s.opt.Store.SetUserDisabled(r.Context(), u.ID, disable); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not update user", "The change could not be saved.")
		return
	}
	s.redirect(w, r, "/settings/users?ok=userupd")
}

func (s *Server) userPassword(w http.ResponseWriter, r *http.Request) {
	u, ok := s.targetUser(w, r)
	if !ok {
		return
	}
	pw, confirm := r.PostFormValue("password"), r.PostFormValue("confirm")
	if errs := validateAccount(u.Username, "", pw, confirm, true); errs["password"] != "" || errs["confirm"] != "" {
		msg := errs["password"]
		if msg == "" {
			msg = errs["confirm"]
		}
		s.usersView(w, r, http.StatusUnprocessableEntity, nil, "Password for "+u.Username+": "+msg)
		return
	}
	hash, err := s.opt.Hasher.Hash(r.Context(), pw)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not update user", "Password hashing failed.")
		return
	}
	if err := s.opt.Store.UpdatePasswordHash(r.Context(), u.ID, hash); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not update user", "The change could not be saved.")
		return
	}
	_ = s.opt.Store.DeleteUserSessions(r.Context(), u.ID)
	s.redirect(w, r, "/settings/users?ok=userupd")
}

// channelFormError re-renders the channel form with errors: only the form for
// HTMX (it replaces the form inside the open dialog), the whole page otherwise.
func (s *Server) channelFormError(w http.ResponseWriter, r *http.Request, title string, f *channelForm) {
	if isHTMX(r) {
		s.fragment(w, http.StatusUnprocessableEntity, "channel_form", "channel_form", &Page{CSRF: csrfFrom(r.Context()), Data: f})
		return
	}
	s.render(w, r, http.StatusUnprocessableEntity, "channel_form", s.page(r, title, "settings", f))
}
