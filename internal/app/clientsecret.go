package app

// The secret of a stored client (design 5.4).
//
// It is shown once, when the client is registered, and never kept: the row holds
// only a keyed hash of it.
//
//	K   = HKDF-SHA-256(ikm = subject salt, info = "go-authn bridge client secret v1")
//	tag = HMAC-SHA-256(K, client_id || 0x00 || secret)
//
// stored as 43 base64url characters, with secret_alg = "hmac-sha256-v1". The
// secret is 32 random bytes, so it needs no slow hash; the key makes a copy of
// the database useless for guessing, and the client ID in the input makes two
// clients' tags differ even for one secret.

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"time"
)

const (
	clientSecretLabel = "go-authn bridge client secret v1"
	// secretTextLen is the length of a secret, and of a tag: 32 bytes in
	// unpadded base64url.
	secretTextLen = 43
)

// clientSecretKey is K, derived from the subject salt under a label of its own.
func clientSecretKey(salt []byte) ([]byte, error) {
	if len(salt) < 32 {
		return nil, errors.New("the subject salt is shorter than 32 bytes")
	}
	return deriveKey(salt, clientSecretLabel)
}

// hashClientSecret is the stored tag of secret for client id.
func hashClientSecret(k []byte, id, secret string) string {
	h := hmac.New(sha256.New, k)
	h.Write([]byte(id))
	h.Write([]byte{0})
	h.Write([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// wellFormedSecret is the shape of every secret this provider issues: exactly 43
// base64url characters. Anything else is refused before it is hashed, so a
// presented secret cannot make the provider hash an unbounded amount, and a
// secret of another shape never matches a tag by accident.
func wellFormedSecret(s string) bool {
	if len(s) != secretTextLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	// The last character of an unpadded 32-byte text carries unused bits: only
	// the canonical spelling is a secret this provider issued.
	_, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil
}

// deriveKey is how a key of the registry is derived from the salt; a test
// replaces it to force the failure of one derivation.
var deriveKey = func(salt []byte, label string) ([]byte, error) {
	return hkdf.Key(sha256.New, salt, nil, label, 32)
}

// randRead is where the registry and the lease draw random bytes; a test
// replaces it to force the failure that crypto/rand reports.
var randRead = rand.Read

// newClientSecret is a fresh secret: 32 random bytes.
func newClientSecret() (string, error) {
	var b [32]byte
	if _, err := randRead(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// matchesSecret says whether presented is the secret of c: the current one, or
// the previous one while now is before secretPrevUntil. Both comparisons are
// made, whatever the first says, and in constant time.
func (c *clientBlock) matchesSecret(k []byte, presented string, now time.Time) bool {
	if !wellFormedSecret(presented) || c.secretHash == "" {
		return false
	}
	tag := hashClientSecret(k, c.ID, presented)
	ok := subtle.ConstantTimeCompare([]byte(tag), []byte(c.secretHash))
	if c.secretHashPrev != "" && now.Before(c.secretPrevUntil) {
		ok |= subtle.ConstantTimeCompare([]byte(tag), []byte(c.secretHashPrev))
	}
	return ok == 1
}
