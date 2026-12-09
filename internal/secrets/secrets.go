// Package secrets encrypts values saved through the UI with AES-256-GCM.
// The 32 byte master key never touches the database.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

const prefix = "v1:"

// Box seals and opens small secret values.
type Box struct{ aead cipher.AEAD }

// NewBox builds a Box from a 32 byte key.
func NewBox(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Seal encrypts plaintext with a fresh random nonce. Output is
// "v1:" + base64(nonce || ciphertext).
func (b *Box) Seal(plaintext string) (string, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := b.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return prefix + base64.StdEncoding.EncodeToString(out), nil
}

// Open decrypts a value produced by Seal.
func (b *Box) Open(sealed string) (string, error) {
	if !strings.HasPrefix(sealed, prefix) {
		return "", errors.New("unrecognised secret format")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, prefix))
	if err != nil {
		return "", errors.New("corrupt secret")
	}
	ns := b.aead.NonceSize()
	if len(raw) < ns+b.aead.Overhead() {
		return "", errors.New("corrupt secret")
	}
	pt, err := b.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", errors.New("cannot decrypt secret: wrong master key or corrupt data")
	}
	return string(pt), nil
}

// GenerateKey returns a new random key encoded as standard base64.
func GenerateKey() (string, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k), nil
}

// DecodeKey parses a base64 (standard or URL, padded or not) 32 byte key.
func DecodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		if k, err := enc.DecodeString(s); err == nil && len(k) == 32 {
			return k, nil
		}
	}
	return nil, errors.New("master key must be 32 random bytes encoded as base64 (run: expirivo genkey)")
}

// LoadKey reads the key from value (the env var content) or, when empty, from
// file. It fails when neither is set.
func LoadKey(value, file string) ([]byte, error) {
	if value != "" {
		return DecodeKey(value)
	}
	if file != "" {
		data, err := os.ReadFile(file) //nolint:gosec // operator supplied key file path
		if err != nil {
			return nil, fmt.Errorf("read master key file: %w", err)
		}
		return DecodeKey(string(data))
	}
	return nil, errors.New("no master key: set EXPIRIVO_MASTER_KEY or EXPIRIVO_MASTER_KEY_FILE (generate one with: expirivo genkey)")
}
