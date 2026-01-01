package crypto

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// Test key generation
func TestGenerateKeyPair(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	// Check key sizes
	if len(kp.PublicKey) != ed25519.PublicKeySize {
		t.Errorf("Invalid public key size: got %d, expected %d", len(kp.PublicKey), ed25519.PublicKeySize)
	}

	if len(kp.PrivateKey) != ed25519.PrivateKeySize {
		t.Errorf("Invalid private key size: got %d, expected %d", len(kp.PrivateKey), ed25519.PrivateKeySize)
	}
}

func TestKeyPairStrings(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	// Test public key string
	pubStr := kp.PublicKeyString()
	if len(pubStr) < 10 {
		t.Errorf("Public key string too short: %s", pubStr)
	}
	if pubStr[:8] != "ed25519:" {
		t.Errorf("Public key string missing prefix: %s", pubStr)
	}

	// Test private key string
	privStr := kp.PrivateKeyString()
	if len(privStr) < 10 {
		t.Errorf("Private key string too short: %s", privStr)
	}
	if privStr[:8] != "ed25519:" {
		t.Errorf("Private key string missing prefix: %s", privStr)
	}
}

func TestParsePublicKey(t *testing.T) {
	// Generate original key pair
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	// Convert to string
	pubStr := kp.PublicKeyString()

	// Parse back
	parsed, err := ParsePublicKey(pubStr)
	if err != nil {
		t.Fatalf("Failed to parse public key: %v", err)
	}

	// Compare
	if !bytes.Equal(parsed, kp.PublicKey) {
		t.Errorf("Parsed public key doesn't match original")
	}
}

func TestParsePrivateKey(t *testing.T) {
	// Generate original key pair
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	// Convert to string
	privStr := kp.PrivateKeyString()

	// Parse back
	parsed, err := ParsePrivateKey(privStr)
	if err != nil {
		t.Fatalf("Failed to parse private key: %v", err)
	}

	// Compare
	if !bytes.Equal(parsed, kp.PrivateKey) {
		t.Errorf("Parsed private key doesn't match original")
	}
}

// Test signing and verification
func TestSignAndVerify(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	message := []byte("Hello, World!")

	// Sign
	signature := Sign(message, kp.PrivateKey)
	if len(signature) != ed25519.SignatureSize {
		t.Errorf("Invalid signature size: got %d, expected %d", len(signature), ed25519.SignatureSize)
	}

	// Verify with correct key
	if !Verify(message, signature, kp.PublicKey) {
		t.Errorf("Valid signature failed verification")
	}

	// Verify with wrong message
	wrongMessage := []byte("Wrong message")
	if Verify(wrongMessage, signature, kp.PublicKey) {
		t.Errorf("Invalid signature passed verification")
	}

	// Verify with wrong key
	wrongKp, _ := GenerateKeyPair()
	if Verify(message, signature, wrongKp.PublicKey) {
		t.Errorf("Signature verified with wrong public key")
	}
}

func TestSignString(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	message := "Test message"

	signature := SignString(message, kp.PrivateKey)
	if !VerifyString(message, signature, kp.PublicKey) {
		t.Errorf("String signature verification failed")
	}
}

func TestSignMultiple(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	msg1 := []byte("part1")
	msg2 := []byte("part2")
	msg3 := []byte("part3")

	// Sign multiple messages
	signature, err := SignMultiple(kp.PrivateKey, msg1, msg2, msg3)
	if err != nil {
		t.Fatalf("Failed to sign multiple messages: %v", err)
	}

	// Verify
	valid, err := VerifyMultiple(kp.PublicKey, signature, msg1, msg2, msg3)
	if err != nil {
		t.Fatalf("Failed to verify multiple messages: %v", err)
	}
	if !valid {
		t.Errorf("Multiple message signature verification failed")
	}

	// Verify with wrong order should fail
	valid, _ = VerifyMultiple(kp.PublicKey, signature, msg2, msg1, msg3)
	if valid {
		t.Errorf("Signature verified with wrong message order")
	}
}

// Test encryption and decryption
func TestEncryptDecrypt(t *testing.T) {
	key, err := GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("Failed to generate encryption key: %v", err)
	}

	plaintext := []byte("Secret message")

	// Encrypt
	ciphertext, err := Encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Ciphertext should be longer (nonce + ciphertext + tag)
	if len(ciphertext) <= len(plaintext) {
		t.Errorf("Ciphertext should be longer than plaintext")
	}

	// Decrypt
	decrypted, err := Decrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	// Compare
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("Decrypted text doesn't match original: got %s, expected %s", string(decrypted), string(plaintext))
	}
}

func TestEncryptDecryptString(t *testing.T) {
	key, err := GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("Failed to generate encryption key: %v", err)
	}

	plaintext := "Secret string message"

	ciphertext, err := EncryptString(plaintext, key)
	if err != nil {
		t.Fatalf("String encryption failed: %v", err)
	}

	decrypted, err := DecryptString(ciphertext, key)
	if err != nil {
		t.Fatalf("String decryption failed: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("Decrypted string doesn't match: got %s, expected %s", decrypted, plaintext)
	}
}

func TestEncryptWithWrongKey(t *testing.T) {
	key1, _ := GenerateEncryptionKey()
	key2, _ := GenerateEncryptionKey()

	plaintext := []byte("Secret")

	ciphertext, err := Encrypt(plaintext, key1)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Try to decrypt with wrong key
	_, err = Decrypt(ciphertext, key2)
	if err == nil {
		t.Errorf("Decryption should fail with wrong key")
	}
}

func TestEncryptionKeyStringConversion(t *testing.T) {
	key, err := GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("Failed to generate encryption key: %v", err)
	}

	// Convert to string
	keyStr := EncryptionKeyString(key)
	if len(keyStr) == 0 {
		t.Errorf("Key string is empty")
	}

	// Parse back
	parsed, err := ParseEncryptionKey(keyStr)
	if err != nil {
		t.Fatalf("Failed to parse encryption key: %v", err)
	}

	// Compare
	if !bytes.Equal(parsed, key) {
		t.Errorf("Parsed key doesn't match original")
	}
}

func TestInvalidKeySize(t *testing.T) {
	shortKey := []byte("too short")
	plaintext := []byte("data")

	_, err := Encrypt(plaintext, shortKey)
	if err == nil {
		t.Errorf("Encrypt should fail with invalid key size")
	}

	_, err = Decrypt(plaintext, shortKey)
	if err == nil {
		t.Errorf("Decrypt should fail with invalid key size")
	}
}

// Benchmark tests
func BenchmarkGenerateKeyPair(b *testing.B) {
	for i := 0; i < b.N; i++ {
		GenerateKeyPair()
	}
}

func BenchmarkSign(b *testing.B) {
	kp, _ := GenerateKeyPair()
	message := []byte("Benchmark message")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Sign(message, kp.PrivateKey)
	}
}

func BenchmarkVerify(b *testing.B) {
	kp, _ := GenerateKeyPair()
	message := []byte("Benchmark message")
	signature := Sign(message, kp.PrivateKey)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Verify(message, signature, kp.PublicKey)
	}
}

func BenchmarkEncrypt(b *testing.B) {
	key, _ := GenerateEncryptionKey()
	plaintext := []byte("Benchmark plaintext message")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Encrypt(plaintext, key)
	}
}

func BenchmarkDecrypt(b *testing.B) {
	key, _ := GenerateEncryptionKey()
	plaintext := []byte("Benchmark plaintext message")
	ciphertext, _ := Encrypt(plaintext, key)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Decrypt(ciphertext, key)
	}
}
