package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
	"github.com/Elanchezhiyan-P/expirivo/internal/testutil"
)

// startTLS serves a self-signed certificate that expires at notAfter.
func startTLS(t *testing.T, notAfter time.Time) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		DNSNames: []string{"probe.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).HandshakeContext(context.Background())
				_ = c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

func TestProbeReadsNotAfter(t *testing.T) {
	want := time.Date(2027, 5, 17, 13, 45, 0, 0, time.UTC)
	addr := startTLS(t, want)
	got, err := Probe(context.Background(), addr, true)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(time.Date(2027, 5, 17, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("expiry = %v", got)
	}
}

func TestProbeBlocksPrivateByDefault(t *testing.T) {
	addr := startTLS(t, time.Now().Add(24*time.Hour))
	_, err := Probe(context.Background(), addr, false)
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("loopback probe should be blocked, got %v", err)
	}
}

func TestProbeErrors(t *testing.T) {
	if _, err := Probe(context.Background(), "no-port", true); err == nil {
		t.Fatal("missing port accepted")
	}
	ln, _ := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	if _, err := Probe(context.Background(), addr, true); err == nil {
		t.Fatal("closed port should fail")
	}
}

func TestValidateTarget(t *testing.T) {
	for _, ok := range []string{"example.com:443", "10.0.0.1:8443", "[::1]:443"} {
		if err := ValidateTarget(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "example.com", "example.com:0", "example.com:99999", "https://example.com:443", "a b:443", "x/y:443", ":443", "example.com:0443"} {
		if ValidateTarget(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestDiscoverKeepsFailedTargets(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(testutil.TempDir(t), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	good := startTLS(t, time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC))
	ln, _ := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	_ = ln.Close()
	for _, v := range []string{good, dead} {
		if err := st.CreateTarget(ctx, &model.Target{Kind: model.TargetTLS, Value: v, Owner: "o"}); err != nil {
			t.Fatal(err)
		}
	}
	src := &Source{Store: st, AllowPrivate: true}
	res, err := src.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 1 || res.Items[0].ExternalID != good || res.Items[0].Type != model.TypeCertificate {
		t.Fatalf("items = %+v", res.Items)
	}
	if len(res.Keep) != 1 || res.Keep[0] != dead {
		t.Fatalf("keep = %v", res.Keep)
	}
	targets, _ := st.ListTargets(ctx, model.TargetTLS)
	var failed, okc int
	for _, tg := range targets {
		if tg.LastError != "" {
			failed++
		} else if !tg.LastChecked.IsZero() {
			okc++
		}
	}
	if failed != 1 || okc != 1 {
		t.Fatalf("recorded results: failed=%d ok=%d", failed, okc)
	}
	if src.MinInterval() != time.Hour || src.Name() != model.SourceTLSProbe {
		t.Fatal("source metadata wrong")
	}
}
