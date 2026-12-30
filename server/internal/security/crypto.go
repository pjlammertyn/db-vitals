package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"strings"
)

const encPrefix = "enc:v1:"

// Cipher provides optional AES-256-GCM envelope encryption for sensitive DB columns.
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher creates an AES-256-GCM cipher from a 32-byte key. A nil/empty key returns a passthrough Cipher.
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) == 0 {
		return &Cipher{}, nil
	}
	if len(key) != 32 {
		return nil, errors.New("AES-256-GCM key must be exactly 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead}, nil
}

// Enabled reports whether at-rest encryption is active.
func (c *Cipher) Enabled() bool {
	return c != nil && c.aead != nil
}

// Encrypt seals plaintext with a random nonce and row-bound AAD.
func (c *Cipher) Encrypt(aad, plaintext string) (string, error) {
	if !c.Enabled() || plaintext == "" {
		return plaintext, nil
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := c.aead.Seal(nonce, nonce, []byte(plaintext), []byte(aad))
	return encPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// DecryptStrict opens an enc:v1: value using the matching AAD and rejects unencrypted plaintext
// when encryption at rest is enabled.
func (c *Cipher) DecryptStrict(aad, ciphertext string) (string, error) {
	if c.Enabled() && ciphertext != "" && !strings.HasPrefix(ciphertext, encPrefix) {
		return "", errors.New("unencrypted plaintext value encountered while encryption at rest is enabled")
	}
	return c.Decrypt(aad, ciphertext)
}

// Decrypt opens an enc:v1: value using the matching AAD. Plaintext values without the prefix pass through.
func (c *Cipher) Decrypt(aad, ciphertext string) (string, error) {
	if !strings.HasPrefix(ciphertext, encPrefix) {
		return ciphertext, nil
	}
	if !c.Enabled() {
		return "", errors.New("encrypted value encountered but --data-key-env is not configured")
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(ciphertext, encPrefix))
	if err != nil {
		return "", err
	}
	ns := c.aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ciphertext shorter than nonce")
	}
	plain, err := c.aead.Open(nil, raw[:ns], raw[ns:], []byte(aad))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
