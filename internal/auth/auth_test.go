package auth

import (
	"context"
	"strings"
	"testing"
	"time"
)

// fast parameters keep tests quick; the encoding logic is identical.
var testParams = Params{MemoryKiB: 64, Time: 1, Threads: 1, KeyLen: 32, SaltLen: 16}

func TestHashVerify(t *testing.T) {
	h := NewHasher(testParams, 2)
	ctx := context.Background()
	enc, err := h.Hash(ctx, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("unexpected encoding: %s", enc)
	}
	enc2, _ := h.Hash(ctx, "correct horse battery")
	if enc == enc2 {
		t.Fatal("salt must be unique per hash")
	}
	ok, rehash, err := h.Verify(ctx, "correct horse battery", enc)
	if err != nil || !ok || rehash {
		t.Fatalf("Verify good = %v %v %v", ok, rehash, err)
	}
	if ok, _, _ := h.Verify(ctx, "wrong", enc); ok {
		t.Fatal("wrong password accepted")
	}
}

func TestRehashWhenParamsChange(t *testing.T) {
	ctx := context.Background()
	old := NewHasher(testParams, 1)
	enc, _ := old.Hash(ctx, "password-12345")
	stronger := testParams
	stronger.Time = 2
	ok, rehash, err := NewHasher(stronger, 1).Verify(ctx, "password-12345", enc)
	if err != nil || !ok || !rehash {
		t.Fatalf("expected ok+rehash, got %v %v %v", ok, rehash, err)
	}
}

func TestVerifyRejectsMalformedAndHugeParams(t *testing.T) {
	h := NewHasher(testParams, 1)
	for _, enc := range []string{"", "plain", "$argon2id$v=19$m=64,t=1,p=1$!!$!!",
		"$argon2id$v=19$m=99999999,t=1,p=1$c2FsdHNhbHQ$aGFzaA"} {
		if _, _, err := h.Verify(context.Background(), "x", enc); err == nil {
			t.Errorf("malformed hash %q accepted", enc)
		}
	}
	long := strings.Repeat("a", MaxPasswordLen+1)
	if _, err := h.Hash(context.Background(), long); err == nil {
		t.Fatal("over-long password hashed")
	}
}

func TestSemaphoreHonoursContext(t *testing.T) {
	h := NewHasher(testParams, 1)
	h.sem <- struct{}{} // occupy the only slot
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := h.Hash(ctx, "password-12345"); err == nil {
		t.Fatal("expected context error while the semaphore is full")
	}
}

func TestTokens(t *testing.T) {
	tok, hash, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) < 43 || hash != HashToken(tok) || !EqualHash(hash, HashToken(tok)) {
		t.Fatalf("token/hash mismatch: %q %q", tok, hash)
	}
	tok2, _, _ := NewToken()
	if tok == tok2 {
		t.Fatal("tokens must be random")
	}
	if EqualToken("", "") || EqualToken("a", "b") || !EqualToken("a", "a") {
		t.Fatal("EqualToken misbehaves")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := NewLimiter(3, time.Minute, func() time.Time { return now })
	for i := 0; i < 3; i++ {
		if b, _ := l.Blocked("k"); b {
			t.Fatalf("blocked too early after %d failures", i)
		}
		l.Fail("k")
	}
	if b, wait := l.Blocked("k"); !b || wait <= 0 {
		t.Fatalf("expected block, got %v %v", b, wait)
	}
	if b, _ := l.Blocked("other"); b {
		t.Fatal("other key must not be blocked")
	}
	now = now.Add(2 * time.Minute)
	if b, _ := l.Blocked("k"); b {
		t.Fatal("block should expire with the window")
	}
	l.Fail("k")
	l.Reset("k")
	if b, _ := l.Blocked("k"); b {
		t.Fatal("reset failed")
	}
}
