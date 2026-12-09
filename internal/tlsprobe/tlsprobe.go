// Package tlsprobe is a discovery source that connects to host:port targets
// and reads the leaf certificate's NotAfter date.
package tlsprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/netguard"
	"github.com/Elanchezhiyan-P/expirivo/internal/source"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
)

const (
	maxParallel  = 8
	probeTimeout = 10 * time.Second
)

// Source probes the TLS targets stored by administrators.
type Source struct {
	Store        *store.Store
	AllowPrivate bool
	Interval     time.Duration
}

// Name implements source.Source.
func (*Source) Name() string { return model.SourceTLSProbe }

// MinInterval implements source.Throttled.
func (s *Source) MinInterval() time.Duration {
	if s.Interval <= 0 {
		return time.Hour
	}
	return s.Interval
}

// Discover implements source.Source. A target that cannot be reached keeps
// its existing item and records the error on the target.
func (s *Source) Discover(ctx context.Context) (source.Result, error) {
	targets, err := s.Store.ListTargets(ctx, model.TargetTLS)
	if err != nil {
		return source.Result{}, err
	}
	type outcome struct {
		t      *model.Target
		expiry time.Time
		err    error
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
			exp, err := Probe(ctx, t.Value, s.AllowPrivate)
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
				ExternalID: o.t.Value, Name: o.t.Value + " certificate", Type: model.TypeCertificate,
				Owner: o.t.Owner, Tags: append([]string{"tls-probe"}, o.t.Tags...), ExpiryDate: o.expiry,
				Notes: "Discovered by TLS probe of " + o.t.Value + ".",
			})
		}
		if err := s.Store.RecordTargetResult(ctx, o.t.ID, msg); err != nil {
			return res, err
		}
	}
	return res, nil
}

// Probe connects to hostport and returns the leaf certificate's expiry date
// (UTC midnight of its NotAfter date). The certificate chain is deliberately
// not verified: the goal is to read the date, and an untrusted or mismatched
// certificate must still be reported rather than hidden.
func Probe(ctx context.Context, hostport string, allowPrivate bool) (time.Time, error) {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return time.Time{}, errors.New("target must be host:port")
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	d := tls.Dialer{
		NetDialer: netguard.Dialer(allowPrivate, probeTimeout),
		Config: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true, //nolint:gosec // reading NotAfter only; see doc comment
			MinVersion:         tls.VersionTLS12,
		},
	}
	conn, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return time.Time{}, fmt.Errorf("connect: %w", cleanErr(err))
	}
	defer func() { _ = conn.Close() }()
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return time.Time{}, errors.New("not a TLS connection")
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return time.Time{}, errors.New("server presented no certificate")
	}
	na := certs[0].NotAfter.UTC()
	return time.Date(na.Year(), na.Month(), na.Day(), 0, 0, 0, 0, time.UTC), nil
}

func cleanErr(err error) error {
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Err != nil {
		return oe.Err
	}
	return err
}

// ValidateTarget checks a host:port string entered by an administrator.
func ValidateTarget(v string) error {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return errors.New("use host:port, for example example.com:443")
	}
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " /\\@?#") {
		return errors.New("enter a host name or IP address without a scheme or path")
	}
	var p int
	if _, err := fmt.Sscanf(port, "%d", &p); err != nil || p < 1 || p > 65535 || fmt.Sprint(p) != port {
		return errors.New("port must be a number between 1 and 65535")
	}
	return nil
}
