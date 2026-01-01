package crypto

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
)

// ParsePrivateKeyHex parses an Ed25519 private key from hex string.
func ParsePrivateKeyHex(hexKey string) (ed25519.PrivateKey, error) {
	if len(hexKey) != 128 {
		return nil, fmt.Errorf("private key must be 128 hex characters (got %d)", len(hexKey))
	}

	keyBytes, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("invalid hex string: %w", err)
	}

	if len(keyBytes) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key must be %d bytes (got %d)", ed25519.PrivateKeySize, len(keyBytes))
	}

	return ed25519.PrivateKey(keyBytes), nil
}

// ParsePublicKeyHex parses an Ed25519 public key from hex string.
func ParsePublicKeyHex(hexKey string) (ed25519.PublicKey, error) {
	if len(hexKey) != 64 {
		return nil, fmt.Errorf("public key must be 64 hex characters (got %d)", len(hexKey))
	}

	keyBytes, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("invalid hex string: %w", err)
	}

	if len(keyBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes (got %d)", ed25519.PublicKeySize, len(keyBytes))
	}

	return ed25519.PublicKey(keyBytes), nil
}

// EncodePrivateKeyHex encodes an Ed25519 private key to hex string.
func EncodePrivateKeyHex(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key)
}

// EncodePublicKeyHex encodes an Ed25519 public key to hex string.
func EncodePublicKeyHex(key ed25519.PublicKey) string {
	return hex.EncodeToString(key)
}

// ParseEncryptionKeyHex parses an AES-256 key from hex string.
func ParseEncryptionKeyHex(hexKey string) ([]byte, error) {
	if len(hexKey) != 64 {
		return nil, fmt.Errorf("encryption key must be 64 hex characters (got %d)", len(hexKey))
	}

	keyBytes, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("invalid hex string: %w", err)
	}

	if len(keyBytes) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes (got %d)", len(keyBytes))
	}

	return keyBytes, nil
}

// EncodeEncryptionKeyHex encodes an AES-256 key to hex string.
func EncodeEncryptionKeyHex(key []byte) (string, error) {
	if len(key) != 32 {
		return "", fmt.Errorf("encryption key must be 32 bytes (got %d)", len(key))
	}
	return hex.EncodeToString(key), nil
}
