package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"syscall"
	"time"
)

func mimeQ(s string) string { return mime.QEncoding.Encode("utf-8", s) }

type webhookNotifier struct {
	url    string
	client *http.Client
}

// ValidateWebhookURL checks scheme and host syntax. Address restrictions are
// enforced at connect time by the dialer, which also defeats DNS rebinding.
func ValidateWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("enter a full URL, for example https://hooks.example.com/abc")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("URL must start with https:// or http://")
	}
	return nil
}

func newWebhook(rawURL string, opt Options) (Notifier, error) {
	if err := ValidateWebhookURL(rawURL); err != nil {
		return nil, fmt.Errorf("webhook: %w", err)
	}
	return &webhookNotifier{url: rawURL, client: newGuardedClient(opt.AllowPrivateTargets)}, nil
}

func (w *webhookNotifier) Kind() string { return "webhook" }

// payload works with Slack and Teams incoming webhooks (the "text" field) and
// carries structured fields for other consumers.
type payload struct {
	Text       string `json:"text"`
	Event      string `json:"event"`
	ItemID     int64  `json:"item_id,omitempty"`
	Name       string `json:"name,omitempty"`
	Type       string `json:"type,omitempty"`
	Owner      string `json:"owner,omitempty"`
	ExpiryDate string `json:"expiry_date,omitempty"`
	DaysLeft   int    `json:"days_left"`
	Threshold  int    `json:"threshold_days"`
	Expired    bool   `json:"expired"`
	URL        string `json:"url,omitempty"`
}

func (w *webhookNotifier) Send(ctx context.Context, m Message) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	event := "expiry_alert"
	if m.Test {
		event = "test"
	}
	body, err := json.Marshal(payload{
		Text: m.Subject + "\n" + m.Body, Event: event, ItemID: m.ItemID, Name: m.ItemName, Type: m.ItemType,
		Owner: m.Owner, ExpiryDate: m.ExpiryDate, DaysLeft: m.DaysLeft, Threshold: m.Threshold,
		Expired: m.Expired, URL: m.Link,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid webhook URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "expirivo")
	resp, err := w.client.Do(req)
	if err != nil {
		// Do not echo the URL: it is a secret.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("webhook request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// newGuardedClient returns an HTTP client whose dialer rejects non-public
// destinations unless allowPrivate is set. The check runs on the resolved IP
// at connect time, so redirects and DNS rebinding cannot bypass it.
func newGuardedClient(allowPrivate bool) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if !allowPrivate {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || isBlocked(ip) {
				return errors.New("destination address is not allowed (private, loopback or link-local); see EXPIRIVO_ALLOW_PRIVATE_TARGETS")
			}
			return nil
		}
	}
	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 10 * time.Second, MaxIdleConns: 2},
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

func isBlocked(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast()
}
