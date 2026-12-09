// Package auth implements password hashing, session and API token handling,
// and login rate limiting.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Params are the Argon2id cost parameters. The defaults exceed the OWASP
// Password Storage Cheat Sheet baseline (m=19 MiB, t=2, p=1).
type Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
	KeyLen    uint32
	SaltLen   uint32
}

// DefaultParams is used for new hashes.
var DefaultParams = Params{MemoryKiB: 47104, Time: 2, Threads: 1, KeyLen: 32, SaltLen: 16}

// MaxPasswordLen bounds input so hashing cannot be abused for resource use.
const MaxPasswordLen = 128

// MinPasswordLen is the minimum accepted password length.
const MinPasswordLen = 12

// Hasher hashes and verifies passwords with a concurrency limit.
type Hasher struct {
	params Params
	sem    chan struct{}
}

// NewHasher returns a Hasher allowing at most maxConcurrent simultaneous
// hashes, which bounds peak memory (maxConcurrent * MemoryKiB).
func NewHasher(p Params, maxConcurrent int) *Hasher {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	return &Hasher{params: p, sem: make(chan struct{}, maxConcurrent)}
}

func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Hasher) release() { <-h.sem }

// Hash returns a PHC style encoded Argon2id hash with a unique random salt.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if len(password) > MaxPasswordLen {
		return "", errors.New("password too long")
	}
	salt := make([]byte, h.params.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	key := argon2.IDKey([]byte(password), salt, h.params.Time, h.params.MemoryKiB, h.params.Threads, h.params.KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, h.params.MemoryKiB, h.params.Time, h.params.Threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

type parsed struct {
	p    Params
	salt []byte
	key  []byte
}

func parse(encoded string) (*parsed, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return nil, errors.New("unsupported hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return nil, errors.New("unsupported argon2 version")
	}
	var p Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.MemoryKiB, &p.Time, &p.Threads); err != nil {
		return nil, errors.New("bad argon2 parameters")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return nil, errors.New("bad salt")
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) == 0 {
		return nil, errors.New("bad hash")
	}
	p.KeyLen, p.SaltLen = uint32(len(key)), uint32(len(salt)) //nolint:gosec // lengths are bounded by the encoded hash, which is limited by DB column content
	// Refuse absurd stored parameters so a tampered row cannot exhaust memory.
	if p.MemoryKiB > 1<<20 || p.Time > 20 || p.Threads == 0 {
		return nil, errors.New("argon2 parameters out of range")
	}
	return &parsed{p: p, salt: salt, key: key}, nil
}

// Verify checks password against an encoded hash in constant time. needsRehash
// is true when the stored parameters differ from the current ones.
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (ok, needsRehash bool, err error) {
	if len(password) > MaxPasswordLen {
		return false, false, nil
	}
	pr, err := parse(encoded)
	if err != nil {
		return false, false, err
	}
	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	defer h.release()
	got := argon2.IDKey([]byte(password), pr.salt, pr.p.Time, pr.p.MemoryKiB, pr.p.Threads, pr.p.KeyLen)
	if subtle.ConstantTimeCompare(got, pr.key) != 1 {
		return false, false, nil
	}
	cur := h.params
	needs := pr.p.MemoryKiB != cur.MemoryKiB || pr.p.Time != cur.Time ||
		pr.p.Threads != cur.Threads || pr.p.KeyLen != cur.KeyLen
	return true, needs, nil
}

// DummyVerify burns comparable CPU time when the user does not exist so that
// response timing does not reveal valid usernames.
func (h *Hasher) DummyVerify(ctx context.Context, password string) {
	salt := make([]byte, h.params.SaltLen)
	if err := h.acquire(ctx); err != nil {
		return
	}
	defer h.release()
	_ = argon2.IDKey([]byte(password), salt, h.params.Time, h.params.MemoryKiB, h.params.Threads, h.params.KeyLen)
}
