package web

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/oidc"
)

// mockIdP is a minimal OpenID Provider: discovery, JWKS and a token endpoint
// that checks the PKCE verifier and signs ID tokens with RS256.
type mockIdP struct {
	srv   *httptest.Server
	key   *rsa.PrivateKey
	mu    sync.Mutex
	codes map[string]grant
}

type grant struct {
	challenge string
	claims    map[string]any
}

func newMockIdP(t *testing.T) *mockIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockIdP{key: key, codes: map[string]grant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": m.srv.URL, "authorization_endpoint": m.srv.URL + "/authorize",
			"token_endpoint": m.srv.URL + "/token", "jwks_uri": m.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported":              []string{"code"}, "subject_types_supported": []string{"public"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"},
		}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		m.mu.Lock()
		g, ok := m.codes[r.PostForm.Get("code")]
		delete(m.codes, r.PostForm.Get("code"))
		m.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
		raw, _ := jwt.Signed(signer).Claims(g.claims).Serialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": raw})
	})
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

// issue registers a code for the pending authorization request and returns it.
func (m *mockIdP) issue(t *testing.T, authURL string, mutate func(claims map[string]any)) string {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	now := time.Now()
	claims := map[string]any{
		"iss": m.srv.URL, "aud": "client-1", "sub": "sub-123", "nonce": q.Get("nonce"),
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"email": "alice@example.com", "email_verified": true, "preferred_username": "alice",
	}
	if mutate != nil {
		mutate(claims)
	}
	code := "code-" + q.Get("state")[:8]
	m.mu.Lock()
	m.codes[code] = grant{challenge: q.Get("code_challenge"), claims: claims}
	m.mu.Unlock()
	return code
}

func newOIDCEnv(t *testing.T, idp *mockIdP, autoCreate bool) *env {
	t.Helper()
	return newEnvWith(t, false, func(o *Options) {
		cfg := oidc.Config{Issuer: idp.srv.URL, ClientID: "client-1", ClientSecret: "s3cret",
			RedirectURL: "http://127.0.0.1/auth/oidc/callback", Name: "TestID"}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		o.OIDC = oidc.New(cfg)
		o.OIDCAutoCreate = autoCreate
	})
}

// beginLogin runs /auth/oidc/login and returns the provider URL and state.
func beginLogin(t *testing.T, e *env) (authURL, state string) {
	t.Helper()
	r := e.get("/auth/oidc/login")
	if r.Code != http.StatusFound {
		t.Fatalf("login start = %d: %s", r.Code, r.body())
	}
	authURL = r.Header().Get("Location")
	u, _ := url.Parse(authURL)
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("state") == "" || q.Get("scope") == "" {
		t.Fatalf("authorization request lacks PKCE/nonce/state: %s", authURL)
	}
	if e.cookies[oidcCookie] != q.Get("state") {
		t.Fatal("state not bound to the browser cookie")
	}
	return authURL, q.Get("state")
}

func firstUser(t *testing.T, e *env) {
	t.Helper()
	e.get("/setup")
	e.post("/setup", url.Values{"username": {"admin"}, "email": {"Alice@Example.com"}, "password": {testPassword}, "confirm": {testPassword}})
}

func signedIn(e *env) bool { return e.cookies[sessionCookie] != "" }

func TestOIDCLinksByVerifiedEmail(t *testing.T) {
	idp := newMockIdP(t)
	e := newOIDCEnv(t, idp, false)
	firstUser(t, e)
	if page := e.get("/login"); !strings.Contains(page.body(), "Sign in with TestID") {
		t.Fatal("SSO button missing")
	}
	authURL, state := beginLogin(t, e)
	code := idp.issue(t, authURL, nil)
	r := e.get("/auth/oidc/callback?code=" + code + "&state=" + state)
	if r.Code != http.StatusSeeOther || !signedIn(e) {
		t.Fatalf("callback = %d signedIn=%v: %s", r.Code, signedIn(e), r.body())
	}
	if page := e.get("/"); !strings.Contains(page.body(), "<strong>admin</strong>") {
		t.Fatal("not signed in as the linked admin")
	}
	// Second login uses the stored identity link, even if the email changes.
	e2 := &env{t: t, st: e.st, h: e.h, cookies: map[string]string{}}
	authURL, state = beginLogin(t, e2)
	code = idp.issue(t, authURL, func(c map[string]any) { c["email"] = "other@example.com"; c["email_verified"] = false })
	if r := e2.get("/auth/oidc/callback?code=" + code + "&state=" + state); r.Code != http.StatusSeeOther || !signedIn(e2) {
		t.Fatalf("returning identity should sign in: %d", r.Code)
	}
}

func TestOIDCRefusesUnverifiedEmailAndUnknownUsers(t *testing.T) {
	idp := newMockIdP(t)
	e := newOIDCEnv(t, idp, false)
	firstUser(t, e)
	authURL, state := beginLogin(t, e)
	code := idp.issue(t, authURL, func(c map[string]any) { c["email_verified"] = false })
	r := e.get("/auth/oidc/callback?code=" + code + "&state=" + state)
	if r.Code != http.StatusForbidden || signedIn(e) || !strings.Contains(r.body(), "No Expirivo account is linked") {
		t.Fatalf("unverified email must not link: %d signedIn=%v", r.Code, signedIn(e))
	}
	authURL, state = beginLogin(t, e)
	code = idp.issue(t, authURL, func(c map[string]any) { c["email"] = "stranger@example.com"; c["sub"] = "sub-999" })
	if r := e.get("/auth/oidc/callback?code=" + code + "&state=" + state); r.Code != http.StatusForbidden || signedIn(e) {
		t.Fatalf("unknown user without auto-create = %d", r.Code)
	}
}

func TestOIDCAutoCreate(t *testing.T) {
	idp := newMockIdP(t)
	e := newOIDCEnv(t, idp, true)
	firstUser(t, e)
	authURL, state := beginLogin(t, e)
	code := idp.issue(t, authURL, func(c map[string]any) {
		c["email"] = "new.person@example.com"
		c["sub"] = "sub-new"
		c["preferred_username"] = "admin" // collides with an existing username
	})
	if r := e.get("/auth/oidc/callback?code=" + code + "&state=" + state); r.Code != http.StatusSeeOther || !signedIn(e) {
		t.Fatalf("auto-create = %d: %s", r.Code, r.body())
	}
	u, err := e.st.GetUserByIdentity(context.Background(), idp.srv.URL, "sub-new")
	if err != nil || u.Role != model.RoleUser || u.Username != "admin-2" || u.PasswordHash != "" {
		t.Fatalf("created user = %+v, %v", u, err)
	}
	// A password-less account cannot log in with a password.
	e3 := &env{t: t, st: e.st, h: e.h, cookies: map[string]string{}}
	e3.get("/login")
	if r := e3.post("/login", url.Values{"username": {"admin-2"}, "password": {""}}); r.Code == http.StatusSeeOther {
		t.Fatal("password-less user logged in with an empty password")
	}
}

func TestOIDCRejectsBadTokensAndStates(t *testing.T) {
	idp := newMockIdP(t)
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"wrong nonce", func(c map[string]any) { c["nonce"] = "attacker" }},
		{"expired token", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }},
		{"wrong audience", func(c map[string]any) { c["aud"] = "someone-else" }},
		{"wrong issuer", func(c map[string]any) { c["iss"] = "https://evil.example" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newOIDCEnv(t, idp, true)
			firstUser(t, e)
			authURL, state := beginLogin(t, e)
			code := idp.issue(t, authURL, tc.mutate)
			if r := e.get("/auth/oidc/callback?code=" + code + "&state=" + state); r.Code != http.StatusUnauthorized || signedIn(e) {
				t.Fatalf("%s accepted: %d", tc.name, r.Code)
			}
		})
	}

	t.Run("state not bound to this browser", func(t *testing.T) {
		e := newOIDCEnv(t, idp, true)
		firstUser(t, e)
		authURL, state := beginLogin(t, e)
		code := idp.issue(t, authURL, nil)
		attacker := &env{t: t, st: e.st, h: e.h, cookies: map[string]string{}}
		if r := attacker.get("/auth/oidc/callback?code=" + code + "&state=" + state); r.Code != http.StatusBadRequest || signedIn(attacker) {
			t.Fatalf("callback without the state cookie = %d", r.Code)
		}
	})
	t.Run("state is single use", func(t *testing.T) {
		e := newOIDCEnv(t, idp, true)
		firstUser(t, e)
		authURL, state := beginLogin(t, e)
		code := idp.issue(t, authURL, nil)
		if r := e.get("/auth/oidc/callback?code=" + code + "&state=" + state); r.Code != http.StatusSeeOther {
			t.Fatalf("first use = %d", r.Code)
		}
		e.cookies[oidcCookie] = state // replay with the cookie restored
		code = idp.issue(t, authURL, nil)
		if r := e.get("/auth/oidc/callback?code=" + code + "&state=" + state); r.Code != http.StatusUnauthorized {
			t.Fatalf("replayed state = %d, want 401", r.Code)
		}
	})
	t.Run("provider error", func(t *testing.T) {
		e := newOIDCEnv(t, idp, true)
		firstUser(t, e)
		_, state := beginLogin(t, e)
		if r := e.get("/auth/oidc/callback?error=access_denied&state=" + state); r.Code != http.StatusUnauthorized {
			t.Fatalf("provider error = %d", r.Code)
		}
	})
}

func TestOIDCDisabledUserAndDisabledFeature(t *testing.T) {
	idp := newMockIdP(t)
	e := newOIDCEnv(t, idp, false)
	firstUser(t, e)
	_, _ = e.st.CreateUser(context.Background(), "carol", "carol@example.com", "", model.RoleUser)
	_ = e.st.SetUserDisabled(context.Background(), 2, true)
	authURL, state := beginLogin(t, e)
	code := idp.issue(t, authURL, func(c map[string]any) { c["email"] = "carol@example.com"; c["sub"] = "carol-sub" })
	if r := e.get("/auth/oidc/callback?code=" + code + "&state=" + state); r.Code != http.StatusForbidden || signedIn(e) {
		t.Fatalf("disabled user via oidc = %d", r.Code)
	}

	plain := newEnv(t, false)
	firstUser(t, plain)
	if r := plain.get("/auth/oidc/login"); r.Code != http.StatusNotFound {
		t.Fatalf("oidc route without config = %d", r.Code)
	}
	if strings.Contains(plain.get("/login").body(), "Sign in with") {
		t.Fatal("SSO button shown without configuration")
	}
}

func TestOIDCConfigValidation(t *testing.T) {
	good := oidc.Config{Issuer: "https://login.example.com", ClientID: "a", ClientSecret: "b", RedirectURL: "https://x.example/auth/oidc/callback"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*oidc.Config){
		"http issuer":    func(c *oidc.Config) { c.Issuer = "http://login.example.com" },
		"no secret":      func(c *oidc.Config) { c.ClientSecret = "" },
		"no base url":    func(c *oidc.Config) { c.RedirectURL = "/auth/oidc/callback" },
		"issuer garbage": func(c *oidc.Config) { c.Issuer = "login" },
	} {
		c := good
		mut(&c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
