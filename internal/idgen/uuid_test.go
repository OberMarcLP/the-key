package idgen

import (
	"strings"
	"testing"
)

func TestGenerateGateID(t *testing.T) {
	id := GenerateGateID()

	// Test format (UUID v4: 8-4-4-4-12)
	if len(id) != 36 {
		t.Errorf("Expected length 36, got %d", len(id))
	}

	// Test hyphens in correct positions
	if id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		t.Errorf("Invalid UUID format: %s", id)
	}

	// Test uniqueness
	id2 := GenerateGateID()
	if id == id2 {
		t.Errorf("Generated identical UUIDs (collision): %s", id)
	}
}

func TestGenerateWayID(t *testing.T) {
	id := GenerateWayID()

	if len(id) != 36 {
		t.Errorf("Expected length 36, got %d", len(id))
	}

	// Test uniqueness
	id2 := GenerateWayID()
	if id == id2 {
		t.Errorf("Generated identical UUIDs (collision): %s", id)
	}
}

func TestGenerateRotationID(t *testing.T) {
	id := GenerateRotationID()

	if len(id) != 36 {
		t.Errorf("Expected length 36, got %d", len(id))
	}

	// Test uniqueness
	id2 := GenerateRotationID()
	if id == id2 {
		t.Errorf("Generated identical UUIDs (collision): %s", id)
	}
}

func TestGenerateSessionToken(t *testing.T) {
	token, err := GenerateSessionToken()
	if err != nil {
		t.Fatalf("Failed to generate session token: %v", err)
	}

	// Test length (32 bytes = 64 hex chars)
	if len(token) != 64 {
		t.Errorf("Expected length 64, got %d", len(token))
	}

	// Test all lowercase hex
	if strings.ToLower(token) != token {
		t.Errorf("Token should be lowercase hex: %s", token)
	}

	// Test uniqueness
	token2, err := GenerateSessionToken()
	if err != nil {
		t.Fatalf("Failed to generate second token: %v", err)
	}
	if token == token2 {
		t.Errorf("Generated identical tokens (collision): %s", token)
	}
}

func TestGenerateRotationToken(t *testing.T) {
	token, err := GenerateRotationToken()
	if err != nil {
		t.Fatalf("Failed to generate rotation token: %v", err)
	}

	if len(token) != 64 {
		t.Errorf("Expected length 64, got %d", len(token))
	}
}

func TestValidateGateID(t *testing.T) {
	tests := []struct {
		name  string
		id    string
		valid bool
	}{
		{"Valid UUID", "3f7a9c2e-1b4d-4f8a-9c3e-7d2a1f4b8c9e", true},
		{"Invalid format", "not-a-uuid", false},
		{"Empty string", "", false},
		{"Without hyphens", "3f7a9c2e1b4d4f8a9c3e7d2a1f4b8c9e", true}, // UUID library accepts this
		{"Wrong length", "3f7a9c2e-1b4d-4f8a", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ValidateGateID(tt.id)
			if result != tt.valid {
				t.Errorf("ValidateGateID(%q) = %v, want %v", tt.id, result, tt.valid)
			}
		})
	}
}

func TestValidateWayID(t *testing.T) {
	validID := GenerateWayID()
	if !ValidateWayID(validID) {
		t.Errorf("Generated ID should be valid: %s", validID)
	}

	if ValidateWayID("invalid") {
		t.Errorf("Should reject invalid ID")
	}
}

func TestValidateRotationID(t *testing.T) {
	validID := GenerateRotationID()
	if !ValidateRotationID(validID) {
		t.Errorf("Generated ID should be valid: %s", validID)
	}
}

func TestValidateSessionToken(t *testing.T) {
	tests := []struct {
		name  string
		token string
		valid bool
	}{
		{"Valid token", "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2", true},
		{"Too short", "a1b2c3d4", false},
		{"Too long", "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2extra", false},
		{"Invalid chars", "z1z2z3z4z5z6z7z8z9z0z1z2z3z4z5z6z7z8z9z0z1z2z3z4z5z6z7z8z9z0z1z2", false},
		{"Empty string", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ValidateSessionToken(tt.token)
			if result != tt.valid {
				t.Errorf("ValidateSessionToken(%q) = %v, want %v", tt.token, result, tt.valid)
			}
		})
	}
}

func TestValidateRotationToken(t *testing.T) {
	token, err := GenerateRotationToken()
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	if !ValidateRotationToken(token) {
		t.Errorf("Generated token should be valid: %s", token)
	}
}

// Benchmark tests
func BenchmarkGenerateGateID(b *testing.B) {
	for i := 0; i < b.N; i++ {
		GenerateGateID()
	}
}

func BenchmarkGenerateSessionToken(b *testing.B) {
	for i := 0; i < b.N; i++ {
		GenerateSessionToken()
	}
}

func BenchmarkValidateGateID(b *testing.B) {
	id := GenerateGateID()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ValidateGateID(id)
	}
}

func BenchmarkValidateSessionToken(b *testing.B) {
	token, _ := GenerateSessionToken()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ValidateSessionToken(token)
	}
}
