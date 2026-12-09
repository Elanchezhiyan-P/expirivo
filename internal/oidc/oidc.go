// Package oidc implements OpenID Connect login (authorization code flow with
// PKCE and a nonce) on top of go-oidc.
package oidc

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Config configures a provider. The client secret comes from the environment.
type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	// Name is shown on the sign-in button.
	Name string
}

// Claims are the verified identity attributes of a login.
type Claims struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	Username      string // preferred_username or name, may be empty
}

type pending struct {
	nonce, verifier string
	created         time.Time
}

// Provider performs the login flow. Discovery happens lazily so that an
// unreachable identity provider does not stop Expirivo from starting.
type Provider struct {
	cfg Config
	now func() time.Time

	mu      sync.Mutex
	prov    *gooidc.Provider
	pending map[string]pending
}

const (
	stateTTL   = 10 * time.Minute
	maxPending = 1000
)

// Validate checks the configuration. The issuer must use https, except for
// loopback hosts, which are allowed for local development.
func (c Config) Validate() error {
	u, err := url.Parse(c.Issuer)
	if err != nil || u.Host == "" {
		return errors.New("oidc issuer must be a full URL")
	}
	host := u.Hostname()
	loop := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && (u.Scheme != "http" || !loop) {
		return errors.New("oidc issuer must use https")
	}
	if c.ClientID == "" || c.ClientSecret == "" {
		return errors.New("oidc client id and client secret are required")
	}
	if ru, err := url.Parse(c.RedirectURL); err != nil || ru.Host == "" || !strings.HasSuffix(ru.Path, "/auth/oidc/callback") {
		return errors.New("oidc needs EXPIRIVO_BASE_URL so the redirect URL can be built")
	}
	return nil
}

// New returns a Provider. Call Config.Validate first.
func New(cfg Config) *Provider {
	if cfg.Name == "" {
		cfg.Name = "single sign-on"
	}
	return &Provider{cfg: cfg, now: time.Now, pending: map[string]pending{}}
}

// Name is the display name for the sign-in button.
func (p *Provider) Name() string { return p.cfg.Name }

func (p *Provider) discover(ctx context.Context) (*gooidc.Provider, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.prov != nil {
		return p.prov, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	prov, err := gooidc.NewProvider(ctx, p.cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	p.prov = prov
	return prov, nil
}

func (p *Provider) oauth(prov *gooidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID: p.cfg.ClientID, ClientSecret: p.cfg.ClientSecret, RedirectURL: p.cfg.RedirectURL,
		Endpoint: prov.Endpoint(), Scopes: []string{gooidc.ScopeOpenID, "email", "profile"},
	}
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Start begins a login. It returns the URL to redirect the browser to and the
// state value, which the caller must also bind to the browser (cookie).
func (p *Provider) Start(ctx context.Context) (authURL, state string, err error) {
	prov, err := p.discover(ctx)
	if err != nil {
		return "", "", err
	}
	state, nonce, verifier := random(), random(), oauth2.GenerateVerifier()
	p.mu.Lock()
	cut := p.now().Add(-stateTTL)
	for k, v := range p.pending {
		if v.created.Before(cut) {
			delete(p.pending, k)
		}
	}
	if len(p.pending) >= maxPending {
		p.mu.Unlock()
		return "", "", errors.New("too many pending logins")
	}
	p.pending[state] = pending{nonce: nonce, verifier: verifier, created: p.now()}
	p.mu.Unlock()
	return p.oauth(prov).AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), gooidc.Nonce(nonce)), state, nil
}

// Finish completes a login: it consumes the state, exchanges the code (with the
// PKCE verifier), verifies the ID token signature, audience, expiry and nonce,
// and returns the claims.
func (p *Provider) Finish(ctx context.Context, state, code string) (*Claims, error) {
	p.mu.Lock()
	pd, ok := p.pending[state]
	delete(p.pending, state) // single use
	p.mu.Unlock()
	if !ok || p.now().Sub(pd.created) > stateTTL {
		return nil, errors.New("login session expired or unknown")
	}
	prov, err := p.discover(ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	tok, err := p.oauth(prov).Exchange(ctx, code, oauth2.VerifierOption(pd.verifier))
	if err != nil {
		return nil, fmt.Errorf("code exchange failed: %w", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return nil, errors.New("provider returned no id_token")
	}
	idt, err := prov.Verifier(&gooidc.Config{ClientID: p.cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("id token rejected: %w", err)
	}
	if idt.Nonce != pd.nonce {
		return nil, errors.New("id token nonce mismatch")
	}
	var c struct {
		Email             string `json:"email"`
		EmailVerified     bool   `json:"email_verified"`
		PreferredUsername string `json:"preferred_username"`
		Name              string `json:"name"`
	}
	if err := idt.Claims(&c); err != nil {
		return nil, fmt.Errorf("claims: %w", err)
	}
	if idt.Subject == "" {
		return nil, errors.New("id token has no subject")
	}
	u := c.PreferredUsername
	if u == "" {
		u = c.Name
	}
	return &Claims{
		Issuer: idt.Issuer, Subject: idt.Subject, Email: strings.TrimSpace(c.Email),
		EmailVerified: c.EmailVerified, Username: u,
	}, nil
}
