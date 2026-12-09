// Package model holds the plain data types shared across Expirivo packages.
package model

import (
	"strconv"
	"strings"
	"time"
)

// DateLayout is the storage and form format for expiry dates.
const DateLayout = "2006-01-02"

// Item types.
const (
	TypeCertificate  = "certificate"
	TypeDomain       = "domain"
	TypeAPIKey       = "api_key"
	TypeClientSecret = "client_secret"
	TypeLicense      = "license"
	TypeSubscription = "subscription"
	TypeContract     = "contract"
	TypeOther        = "other"
)

// ItemTypes lists valid item types in display order.
var ItemTypes = []string{
	TypeCertificate, TypeDomain, TypeAPIKey, TypeClientSecret,
	TypeLicense, TypeSubscription, TypeContract, TypeOther,
}

var typeLabels = map[string]string{
	TypeCertificate:  "TLS certificate",
	TypeDomain:       "Domain",
	TypeAPIKey:       "API key",
	TypeClientSecret: "Client secret",
	TypeLicense:      "Licence",
	TypeSubscription: "Subscription",
	TypeContract:     "Support contract",
	TypeOther:        "Other",
}

// TypeLabel returns a human readable label for an item type.
func TypeLabel(t string) string {
	if l, ok := typeLabels[t]; ok {
		return l
	}
	return t
}

// ValidType reports whether t is a known item type.
func ValidType(t string) bool {
	_, ok := typeLabels[t]
	return ok
}

// Source of an item.
const SourceUI = "ui"

// Roles.
const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

// Item is a tracked thing that expires. It never holds a secret value.
type Item struct {
	ID          int64
	Name        string
	Type        string
	Owner       string
	Tags        []string
	ExpiryDate  time.Time // UTC midnight of the expiry calendar date
	Source      string
	ExternalID  string
	Notes       string
	RenewalLink string
	Thresholds  []int // per-item override; empty means use defaults
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// User is a local account.
type User struct {
	ID           int64
	Username     string
	Email        string
	PasswordHash string
	Role         string
	Disabled     bool
	CreatedAt    time.Time
}

// IsAdmin reports whether the user has the admin role.
func (u *User) IsAdmin() bool { return u != nil && u.Role == RoleAdmin }

// Channel kinds.
const (
	ChannelSMTP    = "smtp"
	ChannelWebhook = "webhook"
)

// Channel is a configured notification channel. SecretEnc holds the
// AES-256-GCM encrypted secret (SMTP password or webhook URL).
type Channel struct {
	ID        int64
	Name      string
	Kind      string
	Config    map[string]string
	SecretEnc string
	Enabled   bool
	CreatedAt time.Time
}

// Alert is one delivery record for an item, threshold, expiry date and channel.
type Alert struct {
	ID          int64
	ItemID      int64
	Threshold   int // days before expiry; 0 means the expired alert
	ExpiryDate  time.Time
	ChannelID   int64
	ChannelName string
	Status      string // "sent" or "failed"
	Error       string
	Attempts    int
	SentAt      time.Time
}

// Alert statuses.
const (
	AlertSent   = "sent"
	AlertFailed = "failed"
)

// FormatThresholds renders thresholds as "30,14,7,1".
func FormatThresholds(t []int) string {
	parts := make([]string, len(t))
	for i, v := range t {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, ",")
}

// ParseThresholds parses a comma separated list of day counts. Values must be
// between 1 and 365. The result is sorted descending with duplicates removed.
func ParseThresholds(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	seen := map[int]bool{}
	var out []int
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 365 {
			return nil, &ThresholdError{Value: p}
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	// insertion sort, descending; lists are tiny.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] > out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

// ThresholdError reports an invalid threshold value.
type ThresholdError struct{ Value string }

func (e *ThresholdError) Error() string {
	return "invalid threshold " + strconv.Quote(e.Value) + ": use whole days between 1 and 365"
}

// DefaultThresholds are used when neither the item nor settings override them.
var DefaultThresholds = []int{30, 14, 7, 1}

// Discovered is an item reported by a Source (inventory file, TLS probe, cloud
// discovery). ExternalID must be stable across runs for the same real thing.
type Discovered struct {
	ExternalID  string
	Name        string
	Type        string
	Owner       string
	Tags        []string
	ExpiryDate  time.Time // UTC midnight
	Notes       string
	RenewalLink string
	Thresholds  []int
}

// Probe target kinds.
const (
	TargetTLS  = "tls"
	TargetRDAP = "rdap"
)

// Target is something an admin asked Expirivo to look up: a TLS endpoint
// (host:port) or a domain name for RDAP.
type Target struct {
	ID          int64
	Kind        string
	Value       string // "host:port" for tls, a domain name for rdap
	Owner       string
	Tags        []string
	LastChecked time.Time
	LastError   string
	CreatedAt   time.Time
}

// Item sources besides the UI.
const (
	SourceInventory = "inventory"
	SourceTLSProbe  = "tls-probe"
	SourceRDAP      = "rdap"
	SourceEntra     = "entra"
	SourceAPI       = "api"
)
