// Package keyring manages server-side HMAC-SHA-256 keys for M2M API key digest generation
// and verification, supporting zero-downtime key rotation.
//
// Plaintext API key secrets are never stored in the database; only the public key_id,
// hmac_key_id, and hex-encoded HMAC-SHA-256 secret_hash are persisted in authz_apps.
package keyring

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Purpose provides domain separation for HMAC digests.
type Purpose string

const (
	// PurposeAPIKey is the HMAC domain purpose for M2M application API keys.
	PurposeAPIKey Purpose = "api_key"
)

const (
	// MinKeyBytes is the minimum decoded HMAC key length (256 bits).
	MinKeyBytes = 32
	// DigestBytes is the SHA-256 digest length in bytes.
	DigestBytes = sha256.Size
	// KeyIDRandomBytes is the random byte length of a generated public key_id.
	KeyIDRandomBytes = 12
	// SecretRandomBytes is the random byte length of a generated API key secret (256 bits).
	SecretRandomBytes = 32

	apiKeyIDPrefix = "azk_"
	domainTag      = "authzly/v1"
)

var (
	ErrUnknownKey     = errors.New("keyring: unknown hmac key id")
	ErrMalformedToken = errors.New("keyring: malformed api key")
	keyIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
)

// Config maps auth.hmac in configuration.
type Config struct {
	ActiveKeyID string            `yaml:"active_key_id" json:"active_key_id" mapstructure:"active_key_id"`
	Keys        map[string]string `yaml:"keys" json:"-" mapstructure:"keys"`
}

// APIKey is a newly issued M2M credential. Raw is returned once to the caller;
// only KeyID, HMACKeyID, and SecretHash are persisted.
type APIKey struct {
	Raw        string // "<key_id>.<secret>"
	KeyID      string // public identifier, e.g. "azk_<16 b64url chars>"
	HMACKeyID  string // server keyring key ID used to compute SecretHash
	SecretHash string // hex-encoded HMAC-SHA-256 digest
}

// Keyring holds validated HMAC keys. Immutable after construction and safe for concurrent use.
type Keyring struct {
	active string
	keys   map[string][]byte
}

// New validates cfg and constructs a Keyring. Errors never leak key material.
func New(cfg Config) (*Keyring, error) {
	if len(cfg.Keys) == 0 {
		return nil, errors.New("keyring: hmac keys must not be empty")
	}
	keys := make(map[string][]byte, len(cfg.Keys))
	for id, encoded := range cfg.Keys {
		if !keyIDPattern.MatchString(id) {
			return nil, fmt.Errorf("keyring: invalid key id %q", id)
		}
		raw, err := decodeKey(strings.TrimSpace(encoded))
		if err != nil {
			return nil, fmt.Errorf("keyring: key %q: %w", id, err)
		}
		keys[id] = raw
	}
	if !keyIDPattern.MatchString(cfg.ActiveKeyID) {
		return nil, fmt.Errorf("keyring: invalid active_key_id %q", cfg.ActiveKeyID)
	}
	if _, ok := keys[cfg.ActiveKeyID]; !ok {
		return nil, fmt.Errorf("keyring: active_key_id %q is not present in keys", cfg.ActiveKeyID)
	}
	return &Keyring{active: cfg.ActiveKeyID, keys: keys}, nil
}

func decodeKey(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty key value")
	}
	var raw []byte
	var err error
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err = enc.DecodeString(s); err == nil {
			break
		}
	}
	if err != nil {
		return nil, errors.New("not valid base64")
	}
	if len(raw) < MinKeyBytes {
		return nil, fmt.Errorf("key too short: %d bytes, need at least %d", len(raw), MinKeyBytes)
	}
	return raw, nil
}

// ActiveKeyID returns the active HMAC key ID used for newly issued credentials.
func (k *Keyring) ActiveKeyID() string { return k.active }

// KeyIDs returns all configured HMAC key IDs in sorted order.
func (k *Keyring) KeyIDs() []string { return slices.Sorted(maps.Keys(k.keys)) }

// Has reports whether hmacKeyID is configured in this Keyring.
func (k *Keyring) Has(hmacKeyID string) bool { _, ok := k.keys[hmacKeyID]; return ok }

// Digest computes HMAC-SHA-256(key, domain || purpose || length-prefixed parts).
func (k *Keyring) Digest(hmacKeyID string, p Purpose, parts ...[]byte) ([]byte, error) {
	key, ok := k.keys[hmacKeyID]
	if !ok {
		return nil, ErrUnknownKey
	}
	mac := hmac.New(sha256.New, key)
	writeField(mac, []byte(domainTag))
	writeField(mac, []byte(p))
	for _, part := range parts {
		writeField(mac, part)
	}
	return mac.Sum(nil), nil
}

type byteWriter interface{ Write([]byte) (int, error) }

func writeField(w byteWriter, b []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	_, _ = w.Write(n[:])
	_, _ = w.Write(b)
}

// NewAPIKey generates a fresh M2M API key and computes its HMAC-SHA-256 digest with the active key.
func (k *Keyring) NewAPIKey() (APIKey, error) {
	idBytes := make([]byte, KeyIDRandomBytes)
	if _, err := rand.Read(idBytes); err != nil {
		return APIKey{}, fmt.Errorf("keyring: read key id random: %w", err)
	}
	secretBytes := make([]byte, SecretRandomBytes)
	if _, err := rand.Read(secretBytes); err != nil {
		return APIKey{}, fmt.Errorf("keyring: read secret random: %w", err)
	}
	keyID := apiKeyIDPrefix + base64.RawURLEncoding.EncodeToString(idBytes)
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)
	digest, err := k.Digest(k.active, PurposeAPIKey, []byte(keyID), []byte(secret))
	if err != nil {
		return APIKey{}, err
	}
	return APIKey{
		Raw:        keyID + "." + secret,
		KeyID:      keyID,
		HMACKeyID:  k.active,
		SecretHash: hex.EncodeToString(digest),
	}, nil
}

// ParseAPIKey splits a raw "<key_id>.<secret>" credential into its components.
func ParseAPIKey(raw string) (keyID, secret string, err error) {
	keyID, secret, ok := strings.Cut(strings.TrimSpace(raw), ".")
	if !ok || keyID == "" || secret == "" || strings.Contains(secret, ".") {
		return "", "", ErrMalformedToken
	}
	return keyID, secret, nil
}

// HashAPIKey computes the hex-encoded HMAC-SHA-256 digest for (keyID, secret) under hmacKeyID.
func (k *Keyring) HashAPIKey(hmacKeyID, keyID, secret string) (string, error) {
	digest, err := k.Digest(hmacKeyID, PurposeAPIKey, []byte(keyID), []byte(secret))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(digest), nil
}

// VerifyAPIKey checks whether (keyID, secret) matches expectedHashHex under hmacKeyID in constant time.
func (k *Keyring) VerifyAPIKey(hmacKeyID, keyID, secret, expectedHashHex string) bool {
	expected, err := hex.DecodeString(expectedHashHex)
	if err != nil || len(expected) != DigestBytes {
		return false
	}
	actual, err := k.Digest(hmacKeyID, PurposeAPIKey, []byte(keyID), []byte(secret))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// GenerateKey generates a new random 256-bit base64-encoded HMAC key.
func GenerateKey() (string, error) {
	raw := make([]byte, MinKeyBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("keyring: read random: %w", err)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}
