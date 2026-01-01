// Package crypto provides cryptographic operations for The Key system.
// It implements Ed25519 signatures, AES-256-GCM encryption, and secure key generation.
package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// KeyPair represents an Ed25519 public/private key pair.
type KeyPair struct {
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

// GenerateKeyPair generates a new Ed25519 key pair for signing.
// Returns a KeyPair with 256-bit (32-byte) keys.
func GenerateKeyPair() (*KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate Ed25519 key pair: %w", err)
	}

	return &KeyPair{
		PublicKey:  pub,
		PrivateKey: priv,
	}, nil
}

// PublicKeyString returns the public key as a base64-encoded string.
// Format: "ed25519:<base64>"
func (k *KeyPair) PublicKeyString() string {
	encoded := base64.StdEncoding.EncodeToString(k.PublicKey)
	return fmt.Sprintf("ed25519:%s", encoded)
}

// PrivateKeyString returns the private key as a base64-encoded string.
// Format: "ed25519:<base64>"
// WARNING: Handle with extreme care! Never log or transmit unencrypted.
func (k *KeyPair) PrivateKeyString() string {
	encoded := base64.StdEncoding.EncodeToString(k.PrivateKey)
	return fmt.Sprintf("ed25519:%s", encoded)
}

// ParsePublicKey parses a base64-encoded public key string.
// Expects format: "ed25519:<base64>"
func ParsePublicKey(keyStr string) (ed25519.PublicKey, error) {
	// Remove "ed25519:" prefix if present
	if len(keyStr) > 8 && keyStr[:8] == "ed25519:" {
		keyStr = keyStr[8:]
	}

	decoded, err := base64.StdEncoding.DecodeString(keyStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key: %w", err)
	}

	if len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key size: got %d bytes, expected %d", len(decoded), ed25519.PublicKeySize)
	}

	return ed25519.PublicKey(decoded), nil
}

// ParsePrivateKey parses a base64-encoded private key string.
// Expects format: "ed25519:<base64>"
func ParsePrivateKey(keyStr string) (ed25519.PrivateKey, error) {
	// Remove "ed25519:" prefix if present
	if len(keyStr) > 8 && keyStr[:8] == "ed25519:" {
		keyStr = keyStr[8:]
	}

	decoded, err := base64.StdEncoding.DecodeString(keyStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode private key: %w", err)
	}

	if len(decoded) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid private key size: got %d bytes, expected %d", len(decoded), ed25519.PrivateKeySize)
	}

	return ed25519.PrivateKey(decoded), nil
}

// GenerateEncryptionKey generates a random 256-bit (32-byte) AES-256 key.
func GenerateEncryptionKey() ([]byte, error) {
	key := make([]byte, 32) // AES-256 requires 32 bytes
	_, err := rand.Read(key)
	if err != nil {
		return nil, fmt.Errorf("failed to generate encryption key: %w", err)
	}
	return key, nil
}

// EncryptionKeyString converts an encryption key to base64 string.
func EncryptionKeyString(key []byte) string {
	return base64.StdEncoding.EncodeToString(key)
}

// ParseEncryptionKey parses a base64-encoded encryption key.
func ParseEncryptionKey(keyStr string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(keyStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode encryption key: %w", err)
	}

	if len(decoded) != 32 {
		return nil, fmt.Errorf("invalid encryption key size: got %d bytes, expected 32", len(decoded))
	}

	return decoded, nil
}
