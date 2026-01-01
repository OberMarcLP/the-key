// Package idgen provides cryptographically secure ID generation
// for gates, ways, rotations, and session tokens.
package idgen

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/google/uuid"
)

// GenerateGateID generates a cryptographically secure UUID v4 for a gate.
// Format: 8-4-4-4-12 hex characters with hyphens
// Example: "3f7a9c2e-1b4d-4f8a-9c3e-7d2a1f4b8c9e"
func GenerateGateID() string {
	return uuid.New().String()
}

// GenerateWayID generates a cryptographically secure UUID v4 for a way.
// Format: 8-4-4-4-12 hex characters with hyphens
// Example: "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
func GenerateWayID() string {
	return uuid.New().String()
}

// GenerateRotationID generates a cryptographically secure UUID v4 for a rotation epoch.
// Format: 8-4-4-4-12 hex characters with hyphens
// Example: "9c3e7d2a-1f4b-4c9e-8f7a-3d2e1b4a9c8f"
func GenerateRotationID() string {
	return uuid.New().String()
}

// GenerateSessionToken generates a cryptographically secure random session token.
// Returns a 64-character hex string (32 bytes of entropy).
// Example: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"
func GenerateSessionToken() (string, error) {
	// 32 bytes = 256 bits of entropy
	b := make([]byte, 32)
	_, err := rand.Read(b)
	if err != nil {
		return "", fmt.Errorf("failed to generate session token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// GenerateRotationToken generates a cryptographically secure random rotation token.
// Returns a 64-character hex string (32 bytes of entropy).
// This is identical to GenerateSessionToken but semantically different.
func GenerateRotationToken() (string, error) {
	return GenerateSessionToken()
}

// ValidateGateID validates that a string is a valid UUID v4 format.
// Returns true if valid, false otherwise.
func ValidateGateID(id string) bool {
	_, err := uuid.Parse(id)
	return err == nil
}

// ValidateWayID validates that a string is a valid UUID v4 format.
// Returns true if valid, false otherwise.
func ValidateWayID(id string) bool {
	_, err := uuid.Parse(id)
	return err == nil
}

// ValidateRotationID validates that a string is a valid UUID v4 format.
// Returns true if valid, false otherwise.
func ValidateRotationID(id string) bool {
	_, err := uuid.Parse(id)
	return err == nil
}

// ValidateSessionToken validates that a string is a valid session token (64-char hex).
// Returns true if valid, false otherwise.
func ValidateSessionToken(token string) bool {
	if len(token) != 64 {
		return false
	}
	_, err := hex.DecodeString(token)
	return err == nil
}

// ValidateRotationToken validates that a string is a valid rotation token (64-char hex).
// Returns true if valid, false otherwise.
func ValidateRotationToken(token string) bool {
	return ValidateSessionToken(token)
}
