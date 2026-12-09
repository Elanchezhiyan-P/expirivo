// Package entra is a discovery source that lists the client secrets and
// certificates of Microsoft Entra ID app registrations through Microsoft
// Graph, and reports their expiry dates. Only metadata is read: Graph never
// returns secret values for existing credentials, and the credential "hint"
// field (the first characters of a secret) is deliberately ignored.
package entra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/source"
)

// Default Microsoft endpoints. Both are fixed Microsoft hosts, not user input,
// so no SSRF guard is needed.
const (
	DefaultAuthBase  = "https://login.microsoftonline.com"
	DefaultGraphBase = "https://graph.microsoft.com"
)

// ExpiredGrace is how long after expiry a credential is still reported, so the
// expired alert fires once. Older expired credentials are usually replaced
// leftovers and would only be noise.
const ExpiredGrace = 7 * 24 * time.Hour

const (
	maxBody   = 8 << 20
	maxPages  = 200
	maxTries  = 3
	maxWait   = 30 * time.Second
	tenantMax = 253
)

var tenantRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)

// Source implements source.Source for one Entra ID tenant.
type Source struct {
	TenantID     string
	ClientID     string
	ClientSecret string

	// Overridable for tests.
	AuthBase  string
	GraphBase string
	Client    *http.Client
	Now       func() time.Time
	Interval  time.Duration
}

// Name implements source.Source.
func (*Source) Name() string { return model.SourceEntra }

// MinInterval implements source.Throttled.
func (s *Source) MinInterval() time.Duration {
	if s.Interval <= 0 {
		return time.Hour
	}
	return s.Interval
}

// Validate checks the configuration.
func (s *Source) Validate() error {
	if len(s.TenantID) > tenantMax || !tenantRE.MatchString(s.TenantID) {
		return errors.New("entra tenant id must be a tenant GUID or domain name")
	}
	if s.ClientID == "" || s.ClientSecret == "" {
		return errors.New("entra client id and client secret are required")
	}
	return nil
}

func (s *Source) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (s *Source) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Source) authBase() string {
	if s.AuthBase != "" {
		return strings.TrimRight(s.AuthBase, "/")
	}
	return DefaultAuthBase
}

func (s *Source) graphBase() string {
	if s.GraphBase != "" {
		return strings.TrimRight(s.GraphBase, "/")
	}
	return DefaultGraphBase
}

type credential struct {
	KeyID       string `json:"keyId"`
	DisplayName string `json:"displayName"`
	EndDateTime string `json:"endDateTime"`
}

type application struct {
	ID                  string       `json:"id"`
	AppID               string       `json:"appId"`
	DisplayName         string       `json:"displayName"`
	PasswordCredentials []credential `json:"passwordCredentials"`
	KeyCredentials      []credential `json:"keyCredentials"`
	Owners              []struct {
		UserPrincipalName string `json:"userPrincipalName"`
		Mail              string `json:"mail"`
		DisplayName       string `json:"displayName"`
	} `json:"owners"`
}

type page struct {
	Value    []application `json:"value"`
	NextLink string        `json:"@odata.nextLink"`
}

// Discover implements source.Source. If anything fails the whole run fails
// and existing items are kept, so a Graph outage never deletes items.
func (s *Source) Discover(ctx context.Context) (source.Result, error) {
	if err := s.Validate(); err != nil {
		return source.Result{}, err
	}
	token, err := s.token(ctx)
	if err != nil {
		return source.Result{}, err
	}
	apps, err := s.listApplications(ctx, token)
	if err != nil {
		return source.Result{}, err
	}
	cutoff := s.now().UTC().Add(-ExpiredGrace)
	var res source.Result
	for _, app := range apps {
		owner := ownerOf(app)
		add := func(c credential, kind, typ string) {
			end, err := time.Parse(time.RFC3339, c.EndDateTime)
			if err != nil || c.KeyID == "" || end.Before(cutoff) {
				return
			}
			end = end.UTC()
			name := fmt.Sprintf("%s - %s (key %s)", app.DisplayName, kind, short(c.KeyID))
			if c.DisplayName != "" {
				name = fmt.Sprintf("%s - %s %q", app.DisplayName, kind, c.DisplayName)
			}
			res.Items = append(res.Items, model.Discovered{
				ExternalID: "entra:" + app.ID + ":" + c.KeyID,
				Name:       truncate(name, 200),
				Type:       typ,
				Owner:      owner,
				Tags:       []string{"entra"},
				ExpiryDate: time.Date(end.Year(), end.Month(), end.Day(), 0, 0, 0, 0, time.UTC),
				Notes: fmt.Sprintf("Entra ID app registration %s (application id %s), credential key id %s. Metadata only.",
					app.DisplayName, app.AppID, c.KeyID),
				RenewalLink: "https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationMenuBlade/~/Credentials/appId/" +
					url.PathEscape(app.AppID),
			})
		}
		for _, c := range app.PasswordCredentials {
			add(c, "client secret", model.TypeClientSecret)
		}
		for _, c := range app.KeyCredentials {
			add(c, "certificate", model.TypeCertificate)
		}
	}
	return res, nil
}

func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func ownerOf(a application) string {
	for _, o := range a.Owners {
		for _, v := range []string{o.UserPrincipalName, o.Mail, o.DisplayName} {
			if v != "" {
				return truncate(v, 100)
			}
		}
	}
	return ""
}

func (s *Source) token(ctx context.Context) (string, error) {
	form := url.Values{
		"client_id": {s.ClientID}, "client_secret": {s.ClientSecret},
		"scope": {s.graphBase() + "/.default"}, "grant_type": {"client_credentials"},
	}
	endpoint := s.authBase() + "/" + url.PathEscape(s.TenantID) + "/oauth2/v2.0/token"
	var out struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	status, err := s.do(ctx, http.MethodPost, endpoint, "", strings.NewReader(form.Encode()), &out)
	if err != nil {
		return "", fmt.Errorf("entra token request: %w", err)
	}
	if status != http.StatusOK || out.AccessToken == "" {
		msg := out.Error
		if out.Description != "" {
			msg += ": " + firstLine(out.Description)
		}
		if msg == "" {
			msg = "HTTP " + strconv.Itoa(status)
		}
		return "", fmt.Errorf("entra sign-in failed (%s). Check tenant id, client id and client secret", msg)
	}
	return out.AccessToken, nil
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return truncate(s, 200)
}

func (s *Source) listApplications(ctx context.Context, token string) ([]application, error) {
	q := url.Values{
		"$select": {"id,appId,displayName,passwordCredentials,keyCredentials"},
		"$expand": {"owners($select=userPrincipalName,mail,displayName)"},
		"$top":    {"100"},
	}
	next := s.graphBase() + "/v1.0/applications?" + q.Encode()
	var all []application
	for i := 0; next != ""; i++ {
		if i >= maxPages {
			return nil, errors.New("entra: too many result pages")
		}
		// Never send the token to a host other than the Graph endpoint.
		if !strings.HasPrefix(next, s.graphBase()+"/") {
			return nil, errors.New("entra: refusing to follow a next link outside the Graph endpoint")
		}
		var p page
		status, err := s.do(ctx, http.MethodGet, next, token, nil, &p)
		if err != nil {
			return nil, fmt.Errorf("entra graph request: %w", err)
		}
		switch status {
		case http.StatusOK:
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, errors.New("entra graph refused the request (HTTP " + strconv.Itoa(status) +
				"): grant the Application.Read.All application permission and admin consent")
		default:
			return nil, fmt.Errorf("entra graph returned HTTP %d", status)
		}
		all = append(all, p.Value...)
		next = p.NextLink
	}
	return all, nil
}

// do sends a request, retrying on throttling (429) and 503 with Retry-After,
// and decodes a JSON response body into out (also for non-200 statuses).
func (s *Source) do(ctx context.Context, method, endpoint, bearer string, body io.Reader, out any) (int, error) {
	var payload []byte
	if body != nil {
		payload, _ = io.ReadAll(body)
	}
	for attempt := 1; ; attempt++ {
		var rd io.Reader
		if payload != nil {
			rd = strings.NewReader(string(payload))
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, rd)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Accept", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := s.client().Do(req)
		if err != nil {
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return 0, err
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		_ = resp.Body.Close()
		if rerr != nil {
			return 0, rerr
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) && attempt < maxTries {
			wait := time.Duration(attempt) * time.Second
			if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs >= 0 {
				wait = time.Duration(secs) * time.Second
			}
			if wait > maxWait {
				wait = maxWait
			}
			select {
			case <-time.After(wait):
				continue
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		_ = json.Unmarshal(data, out) // best effort: error bodies carry a message too
		return resp.StatusCode, nil
	}
}
