// Package rdap is a discovery source that reads domain registration expiry
// dates through RDAP (RFC 9082 and 9083), using the IANA bootstrap registry
// (RFC 9224) to find the registry server for each top-level domain.
package rdap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/netguard"
	"github.com/Elanchezhiyan-P/expirivo/internal/source"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
)

// DefaultBootstrapURL is the IANA RDAP bootstrap file for domain names.
const DefaultBootstrapURL = "https://data.iana.org/rdap/dns.json"

const (
	bootstrapTTL = 24 * time.Hour
	maxBody      = 2 << 20
	maxParallel  = 4
)

// Source looks up the RDAP targets stored by administrators.
type Source struct {
	Store        *store.Store
	AllowPrivate bool
	// BootstrapURL overrides DefaultBootstrapURL (tests).
	BootstrapURL string
	Interval     time.Duration

	once   sync.Once
	client *http.Client

	mu        sync.Mutex
	services  map[string][]string
	fetchedAt time.Time
}

// Name implements source.Source.
func (*Source) Name() string { return model.SourceRDAP }

// MinInterval implements source.Throttled. Registries rate limit and expiry
// dates change rarely, so domains are checked a few times a day.
func (s *Source) MinInterval() time.Duration {
	if s.Interval <= 0 {
		return 6 * time.Hour
	}
	return s.Interval
}

func (s *Source) http() *http.Client {
	s.once.Do(func() { s.client = netguard.HTTPClient(s.AllowPrivate, 20*time.Second) })
	return s.client
}

// Discover implements source.Source.
func (s *Source) Discover(ctx context.Context) (source.Result, error) {
	targets, err := s.Store.ListTargets(ctx, model.TargetRDAP)
	if err != nil {
		return source.Result{}, err
	}
	type outcome struct {
		t   *model.Target
		exp time.Time
		err error
	}
	results := make([]outcome, len(targets))
	sem := make(chan struct{}, maxParallel)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			exp, err := s.Lookup(ctx, t.Value)
			results[i] = outcome{t, exp, err}
		}()
	}
	wg.Wait()

	var res source.Result
	for _, o := range results {
		msg := ""
		if o.err != nil {
			msg = o.err.Error()
			res.Keep = append(res.Keep, o.t.Value)
		} else {
			res.Items = append(res.Items, model.Discovered{
				ExternalID: o.t.Value, Name: o.t.Value + " domain registration", Type: model.TypeDomain,
				Owner: o.t.Owner, Tags: append([]string{"rdap"}, o.t.Tags...), ExpiryDate: o.exp,
				Notes: "Registration expiry read from RDAP.",
			})
		}
		if err := s.Store.RecordTargetResult(ctx, o.t.ID, msg); err != nil {
			return res, err
		}
	}
	return res, nil
}

var domainRE = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidateDomain checks a domain name entered by an administrator.
func ValidateDomain(d string) error {
	if len(d) > 253 || !domainRE.MatchString(d) {
		return errors.New("enter a domain name such as example.com (letters, digits and hyphens, no scheme or port)")
	}
	return nil
}

func (s *Source) bootstrap(ctx context.Context) (map[string][]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.services != nil && time.Since(s.fetchedAt) < bootstrapTTL {
		return s.services, nil
	}
	url := s.BootstrapURL
	if url == "" {
		url = DefaultBootstrapURL
	}
	var doc struct {
		Services [][][]string `json:"services"`
	}
	if err := s.getJSON(ctx, url, &doc); err != nil {
		if s.services != nil {
			return s.services, nil // keep serving a stale registry rather than failing
		}
		return nil, fmt.Errorf("rdap bootstrap: %w", err)
	}
	m := map[string][]string{}
	for _, svc := range doc.Services {
		if len(svc) != 2 {
			continue
		}
		for _, tld := range svc[0] {
			m[strings.ToLower(tld)] = svc[1]
		}
	}
	s.services, s.fetchedAt = m, time.Now()
	return m, nil
}

func (s *Source) getJSON(ctx context.Context, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "expirivo")
	resp, err := s.http().Do(req)
	if err != nil {
		return cleanErr(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return errors.New("not found")
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return errors.New("rate limited by the registry, will retry later")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(out)
}

func cleanErr(err error) error {
	var ue interface{ Unwrap() error }
	if errors.As(err, &ue) && ue.Unwrap() != nil {
		return ue.Unwrap()
	}
	return err
}

// Lookup returns the registration expiry date (UTC midnight) of a domain.
func (s *Source) Lookup(ctx context.Context, domain string) (time.Time, error) {
	if err := ValidateDomain(domain); err != nil {
		return time.Time{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	svc, err := s.bootstrap(ctx)
	if err != nil {
		return time.Time{}, err
	}
	tld := domain[strings.LastIndex(domain, ".")+1:]
	bases := svc[tld]
	if len(bases) == 0 {
		return time.Time{}, fmt.Errorf("no RDAP service is published for .%s", tld)
	}
	base := bases[0]
	for _, b := range bases { // prefer https
		if strings.HasPrefix(b, "https://") {
			base = b
			break
		}
	}
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	var doc struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
	}
	if err := s.getJSON(ctx, base+"domain/"+domain, &doc); err != nil {
		return time.Time{}, fmt.Errorf("lookup %s: %w", domain, err)
	}
	for _, e := range doc.Events {
		if strings.EqualFold(e.Action, "expiration") {
			t, err := time.Parse(time.RFC3339, e.Date)
			if err != nil {
				return time.Time{}, fmt.Errorf("unreadable expiration date %q", e.Date)
			}
			t = t.UTC()
			return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC), nil
		}
	}
	return time.Time{}, errors.New("the registry does not publish an expiration date for this domain")
}
