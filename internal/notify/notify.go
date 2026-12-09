// Package notify defines the Notifier interface and the SMTP and webhook
// implementations.
package notify

import (
	"context"
	"fmt"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/secrets"
)

// Message is what a Notifier delivers.
type Message struct {
	Subject string
	Body    string
	// Structured fields for machine consumers (webhook JSON).
	ItemID     int64
	ItemName   string
	ItemType   string
	Owner      string
	ExpiryDate string
	DaysLeft   int
	Threshold  int
	Expired    bool
	Link       string
	Test       bool
}

// Notifier delivers a Message to one destination.
type Notifier interface {
	Kind() string
	Send(ctx context.Context, m Message) error
}

// Options control how notifiers are built.
type Options struct {
	// AllowPrivateTargets lets webhooks reach loopback, private and link-local
	// addresses. Off by default to limit SSRF exposure.
	AllowPrivateTargets bool
}

// Build creates a Notifier from a stored channel, decrypting its secret.
func Build(c *model.Channel, box *secrets.Box, opt Options) (Notifier, error) {
	secret := ""
	if c.SecretEnc != "" {
		s, err := box.Open(c.SecretEnc)
		if err != nil {
			return nil, fmt.Errorf("channel %q: %w", c.Name, err)
		}
		secret = s
	}
	switch c.Kind {
	case model.ChannelSMTP:
		return newSMTP(c.Config, secret)
	case model.ChannelWebhook:
		return newWebhook(secret, opt)
	}
	return nil, fmt.Errorf("channel %q: unknown kind %q", c.Name, c.Kind)
}
