package crypto

import (
	"crypto/ed25519"
	"testing"
)

func TestParsePrivateKeyHex(t *testing.T) {
	// Generate a key pair
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	// Encode to hex
	hexKey := EncodePrivateKeyHex(kp.PrivateKey)

	// Parse back
	parsed, err := ParsePrivateKeyHex(hexKey)
	if err != nil {
		t.Fatalf("Failed to parse private key: %v", err)
	}

	// Compare
	if string(parsed) != string(kp.PrivateKey) {
		t.Error("Parsed key doesn't match original")
	}
}

func TestParsePrivateKeyHexInvalid(t *testing.T) {
	tests := []struct {
		name   string
		hexKey string
	}{
		{"Too short", "abc123"},
		{"Too long", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefXXXX"},
		{"Invalid hex", "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParsePrivateKeyHex(tt.hexKey)
			if err == nil {
				t.Errorf("Should fail for %s", tt.name)
			}
		})
	}
}

func TestParsePublicKeyHex(t *testing.T) {
	// Generate a key pair
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	// Encode to hex
	hexKey := EncodePublicKeyHex(kp.PublicKey)

	// Parse back
	parsed, err := ParsePublicKeyHex(hexKey)
	if err != nil {
		t.Fatalf("Failed to parse public key: %v", err)
	}

	// Compare
	if string(parsed) != string(kp.PublicKey) {
		t.Error("Parsed key doesn't match original")
	}
}

func TestParsePublicKeyHexInvalid(t *testing.T) {
	tests := []struct {
		name   string
		hexKey string
	}{
		{"Too short", "abc123"},
		{"Too long", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefXXXX"},
		{"Invalid hex", "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParsePublicKeyHex(tt.hexKey)
			if err == nil {
				t.Errorf("Should fail for %s", tt.name)
			}
		})
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	// Generate key pair
	kp, _ := GenerateKeyPair()

	// Encode
	privHex := EncodePrivateKeyHex(kp.PrivateKey)
	pubHex := EncodePublicKeyHex(kp.PublicKey)

	// Decode
	privKey, err := ParsePrivateKeyHex(privHex)
	if err != nil {
		t.Fatalf("Failed to parse private key: %v", err)
	}

	pubKey, err := ParsePublicKeyHex(pubHex)
	if err != nil {
		t.Fatalf("Failed to parse public key: %v", err)
	}

	// Verify
	if string(privKey) != string(kp.PrivateKey) {
		t.Error("Private key round-trip failed")
	}

	if string(pubKey) != string(kp.PublicKey) {
		t.Error("Public key round-trip failed")
	}

	// Test signing with round-tripped keys
	msg := []byte("test message")
	sig := ed25519.Sign(privKey, msg)
	if !ed25519.Verify(pubKey, msg, sig) {
		t.Error("Signature verification failed with round-tripped keys")
	}
}

func TestParseEncryptionKeyHex(t *testing.T) {
	// Generate encryption key
	key, err := GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("Failed to generate encryption key: %v", err)
	}

	// Encode to hex
	hexKey, err := EncodeEncryptionKeyHex(key)
	if err != nil {
		t.Fatalf("Failed to encode key: %v", err)
	}

	// Parse back
	parsed, err := ParseEncryptionKeyHex(hexKey)
	if err != nil {
		t.Fatalf("Failed to parse encryption key: %v", err)
	}

	// Compare
	if string(parsed) != string(key) {
		t.Error("Parsed encryption key doesn't match original")
	}
}

func TestParseEncryptionKeyHexInvalid(t *testing.T) {
	tests := []struct {
		name   string
		hexKey string
	}{
		{"Too short", "abc123"},
		{"Too long", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefXXXX"},
		{"Invalid hex", "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseEncryptionKeyHex(tt.hexKey)
			if err == nil {
				t.Errorf("Should fail for %s", tt.name)
			}
		})
	}
}

func TestEncodeEncryptionKeyHexInvalidLength(t *testing.T) {
	// Key with wrong length
	shortKey := make([]byte, 16)
	_, err := EncodeEncryptionKeyHex(shortKey)
	if err == nil {
		t.Error("Should fail with wrong key length")
	}

	longKey := make([]byte, 48)
	_, err = EncodeEncryptionKeyHex(longKey)
	if err == nil {
		t.Error("Should fail with wrong key length")
	}
}

func TestEncryptionKeyRoundTrip(t *testing.T) {
	// Generate key
	key, _ := GenerateEncryptionKey()

	// Encode
	hexKey, _ := EncodeEncryptionKeyHex(key)

	// Decode
	parsed, err := ParseEncryptionKeyHex(hexKey)
	if err != nil {
		t.Fatalf("Failed to parse: %v", err)
	}

	// Verify
	if string(parsed) != string(key) {
		t.Error("Encryption key round-trip failed")
	}

	// Test encryption/decryption with round-tripped key
	plaintext := []byte("test data")
	ciphertext, err := Encrypt(plaintext, parsed)
	if err != nil {
		t.Fatalf("Failed to encrypt: %v", err)
	}

	decrypted, err := Decrypt(ciphertext, parsed)
	if err != nil {
		t.Fatalf("Failed to decrypt: %v", err)
	}

	if string(decrypted) != string(plaintext) {
		t.Error("Decrypted data doesn't match original")
	}
}

func TestKeyFormats(t *testing.T) {
	kp, _ := GenerateKeyPair()

	privHex := EncodePrivateKeyHex(kp.PrivateKey)
	pubHex := EncodePublicKeyHex(kp.PublicKey)

	// Private key should be 128 hex chars
	if len(privHex) != 128 {
		t.Errorf("Private key hex length: got %d, expected 128", len(privHex))
	}

	// Public key should be 64 hex chars
	if len(pubHex) != 64 {
		t.Errorf("Public key hex length: got %d, expected 64", len(pubHex))
	}

	// Encryption key
	encKey, _ := GenerateEncryptionKey()
	encHex, _ := EncodeEncryptionKeyHex(encKey)

	// Should be 64 hex chars
	if len(encHex) != 64 {
		t.Errorf("Encryption key hex length: got %d, expected 64", len(encHex))
	}
}
