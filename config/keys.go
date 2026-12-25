package config

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	// MinSigningKeyBits is the minimum accepted RSA signing key size.
	MinSigningKeyBits = 2048
	// RequiredKeyBytes is the required size of token.key and cookie.key material.
	RequiredKeyBytes = 32
)

// Keys holds the persistent key material loaded from disk.
type Keys struct {
	SigningKey *rsa.PrivateKey
	KeyID      string
	CryptoKey  [32]byte
	CookieKey  []byte
}

// LoadKeys loads the RSA signing key, token key, and cookie key from the
// paths configured in cfg.
func LoadKeys(cfg *Config) (*Keys, error) {
	signingKey, kid, err := LoadSigningKey(cfg.SigningKeyFile)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	tokenKey, err := LoadRandomKey(cfg.TokenKeyFile)
	if err != nil {
		return nil, fmt.Errorf("token key: %w", err)
	}
	cookieKey, err := LoadRandomKey(cfg.CookieKeyFile)
	if err != nil {
		return nil, fmt.Errorf("cookie key: %w", err)
	}
	return &Keys{
		SigningKey: signingKey,
		KeyID:      kid,
		CryptoKey:  sha256.Sum256(tokenKey),
		CookieKey:  cookieKey,
	}, nil
}

// LoadSigningKey parses a PEM encoded RSA private key (PKCS#1 or PKCS#8),
// rejects keys smaller than MinSigningKeyBits, and derives a stable JWK
// thumbprint key ID.
func LoadSigningKey(path string) (*rsa.PrivateKey, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("read file: %w", err)
	}
	return ParseSigningKeyPEM(data)
}

// ParseSigningKeyPEM parses an RSA private key from PEM bytes.
func ParseSigningKeyPEM(data []byte) (*rsa.PrivateKey, string, error) {
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, "", errors.New("no PEM block found")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", errors.New("unexpected trailing data after PEM block")
	}

	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, "", fmt.Errorf("parse PKCS#1 RSA key: %w", err)
		}
		key = parsed
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, "", fmt.Errorf("parse PKCS#8 key: %w", err)
		}
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, "", errors.New("PKCS#8 key is not an RSA private key")
		}
		key = rsaKey
	default:
		return nil, "", fmt.Errorf("unsupported PEM block type %q", block.Type)
	}

	if err := key.Validate(); err != nil {
		return nil, "", fmt.Errorf("invalid RSA private key: %w", err)
	}
	if key.N.BitLen() < MinSigningKeyBits {
		return nil, "", fmt.Errorf("RSA key is %d bits, minimum is %d", key.N.BitLen(), MinSigningKeyBits)
	}

	thumbprint, err := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, "", fmt.Errorf("compute key thumbprint: %w", err)
	}
	return key, base64.RawURLEncoding.EncodeToString(thumbprint), nil
}

// LoadRandomKey reads 32 bytes of key material from path. The file may
// contain raw 32 bytes or base64 text encoding 32 bytes (with optional
// whitespace/newline, as produced by `openssl rand -base64 32`).
func LoadRandomKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}
	return ParseRandomKey(data)
}

// ParseRandomKey decodes raw or base64 key material and requires 32 bytes.
func ParseRandomKey(data []byte) ([]byte, error) {
	if len(data) == RequiredKeyBytes {
		out := make([]byte, RequiredKeyBytes)
		copy(out, data)
		return out, nil
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("key file is empty")
	}
	if len(trimmed) == RequiredKeyBytes {
		out := make([]byte, RequiredKeyBytes)
		copy(out, trimmed)
		return out, nil
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		decoded, err := enc.DecodeString(string(trimmed))
		if err == nil && len(decoded) == RequiredKeyBytes {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("key material must be %d bytes (raw or base64 encoded)", RequiredKeyBytes)
}
