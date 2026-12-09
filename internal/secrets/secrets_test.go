package secrets

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newBox(t *testing.T) (*Box, []byte) {
	t.Helper()
	k := bytes.Repeat([]byte{7}, 32)
	b, err := NewBox(k)
	if err != nil {
		t.Fatal(err)
	}
	return b, k
}

func TestSealOpenRoundTrip(t *testing.T) {
	b, _ := newBox(t)
	s1, err := b.Seal("https://hooks.example.com/secret")
	if err != nil {
		t.Fatal(err)
	}
	s2, _ := b.Seal("https://hooks.example.com/secret")
	if s1 == s2 {
		t.Fatal("nonce must be random: identical plaintext produced identical ciphertext")
	}
	if strings.Contains(s1, "hooks.example.com") {
		t.Fatal("ciphertext leaks plaintext")
	}
	got, err := b.Open(s1)
	if err != nil || got != "https://hooks.example.com/secret" {
		t.Fatalf("Open = %q, %v", got, err)
	}
}

func TestOpenRejectsTamperingAndWrongKey(t *testing.T) {
	b, _ := newBox(t)
	s, _ := b.Seal("value")
	tampered := s[:len(s)-4] + "AAAA"
	if _, err := b.Open(tampered); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	other, _ := NewBox(bytes.Repeat([]byte{9}, 32))
	if _, err := other.Open(s); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := b.Open("plain"); err == nil {
		t.Fatal("unprefixed value accepted")
	}
}

func TestKeyHandling(t *testing.T) {
	if _, err := NewBox([]byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := DecodeKey(k); err != nil || len(raw) != 32 {
		t.Fatalf("DecodeKey(generated) = %d bytes, %v", len(raw), err)
	}
	if _, err := LoadKey("", ""); err == nil {
		t.Fatal("missing key must be an error")
	}
	if _, err := DecodeKey("not-a-key"); err == nil {
		t.Fatal("bad key accepted")
	}
	f := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(f, []byte(k+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey("", f); err != nil {
		t.Fatalf("key file: %v", err)
	}
}
