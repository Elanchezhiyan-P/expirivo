package notify

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Elanchezhiyan-P/expirivo/internal/netguard"
)

func TestIsBlocked(t *testing.T) {
	blocked := []string{"127.0.0.1", "::1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0", "fe80::1", "fc00::1"}
	for _, s := range blocked {
		if !netguard.IsBlocked(net.ParseIP(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if netguard.IsBlocked(net.ParseIP(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

func TestWebhookGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()

	n, err := newWebhook(srv.URL+"/hook?token=abc", Options{})
	if err != nil {
		t.Fatal(err)
	}
	err = n.Send(context.Background(), Message{Subject: "s", Body: "b"})
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("loopback must be blocked by default, got %v", err)
	}
	if strings.Contains(err.Error(), "token=abc") {
		t.Fatal("error leaks the webhook URL")
	}
	n, _ = newWebhook(srv.URL, Options{AllowPrivateTargets: true})
	if err := n.Send(context.Background(), Message{Subject: "s", Body: "b"}); err != nil {
		t.Fatalf("allowed target failed: %v", err)
	}
}

func TestWebhookNon2xxIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }))
	defer srv.Close()
	n, _ := newWebhook(srv.URL, Options{AllowPrivateTargets: true})
	if err := n.Send(context.Background(), Message{}); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidateWebhookURL(t *testing.T) {
	for _, bad := range []string{"", "hooks.example.com", "ftp://x.example.com", "javascript:alert(1)", "https://"} {
		if ValidateWebhookURL(bad) == nil {
			t.Errorf("%q should be invalid", bad)
		}
	}
	if err := ValidateWebhookURL("https://hooks.slack.com/services/T/B/X"); err != nil {
		t.Error(err)
	}
}

func TestSMTPConfigValidation(t *testing.T) {
	good := map[string]string{"host": "smtp.example.com", "port": "587", "from": "Expirivo <a@example.com>", "to": "b@example.com, c@example.com"}
	if _, err := newSMTP(good, "pw"); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(map[string]string){
		"no host":  func(m map[string]string) { delete(m, "host") },
		"bad port": func(m map[string]string) { m["port"] = "99999" },
		"bad from": func(m map[string]string) { m["from"] = "nope" },
		"bad to":   func(m map[string]string) { m["to"] = "" },
		"bad mode": func(m map[string]string) { m["security"] = "ssl3" },
	}
	for name, mutate := range cases {
		m := map[string]string{}
		for k, v := range good {
			m[k] = v
		}
		mutate(m)
		if _, err := newSMTP(m, ""); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestSanitizeHeaderStopsInjection(t *testing.T) {
	got := sanitizeHeader("Subject\r\nBcc: attacker@example.com")
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("CR/LF survived: %q", got)
	}
}
