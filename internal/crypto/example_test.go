package crypto_test

import (
	"fmt"

	"github.com/andrinjud/the-key/internal/crypto"
)

func ExampleGenerateKeyPair() {
	// Generate a new Ed25519 key pair
	keyPair, err := crypto.GenerateKeyPair()
	if err != nil {
		panic(err)
	}

	// Export keys as strings (for configuration files)
	publicKeyStr := keyPair.PublicKeyString()
	privateKeyStr := keyPair.PrivateKeyString()

	fmt.Println("Keys generated successfully")
	fmt.Printf("Public key format: %s...\n", publicKeyStr[:20])
	fmt.Printf("Private key format: %s...\n", privateKeyStr[:20])

	// Output:
	// Keys generated successfully
	// Public key format: ed25519:...
	// Private key format: ed25519:...
}

func ExampleSign() {
	// Generate key pair
	keyPair, _ := crypto.GenerateKeyPair()

	// Sign a message
	message := []byte("Important message")
	signature := crypto.Sign(message, keyPair.PrivateKey)

	// Verify signature
	valid := crypto.Verify(message, signature, keyPair.PublicKey)

	fmt.Printf("Signature valid: %v\n", valid)

	// Output:
	// Signature valid: true
}

func ExampleEncrypt() {
	// Generate encryption key
	key, _ := crypto.GenerateEncryptionKey()

	// Encrypt data
	plaintext := []byte("Secret message")
	ciphertext, _ := crypto.Encrypt(plaintext, key)

	// Decrypt data
	decrypted, _ := crypto.Decrypt(ciphertext, key)

	fmt.Printf("Decrypted: %s\n", string(decrypted))

	// Output:
	// Decrypted: Secret message
}

func ExampleSignMultiple() {
	// Generate key pair
	keyPair, _ := crypto.GenerateKeyPair()

	// Sign multiple pieces of data together
	// This is useful for signing structured messages like:
	// gate_id + timestamp + nonce
	gateID := []byte("3f7a9c2e-1b4d-4f8a-9c3e-7d2a1f4b8c9e")
	timestamp := []byte("1704067200")
	nonce := []byte("random-nonce-123")

	signature, _ := crypto.SignMultiple(keyPair.PrivateKey, gateID, timestamp, nonce)

	// Verify (must be in same order!)
	valid, _ := crypto.VerifyMultiple(keyPair.PublicKey, signature, gateID, timestamp, nonce)

	fmt.Printf("Multi-part signature valid: %v\n", valid)

	// Output:
	// Multi-part signature valid: true
}
