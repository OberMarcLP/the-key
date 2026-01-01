package main

import (
	"fmt"
	"log"

	"github.com/andrinjud/the-key/internal/crypto"
	"github.com/andrinjud/the-key/internal/idgen"
)

func main() {
	fmt.Println("=== The Key - Cryptographic Key Generator ===\n")

	// Generate Ed25519 key pair for signing
	fmt.Println("Generating Ed25519 signing key pair...")
	signingPair, err := crypto.GenerateKeyPair()
	if err != nil {
		log.Fatalf("Failed to generate signing key pair: %v", err)
	}

	privateKeyHex := crypto.EncodePrivateKeyHex(signingPair.PrivateKey)
	publicKeyHex := crypto.EncodePublicKeyHex(signingPair.PublicKey)

	fmt.Println("\n--- Ed25519 Signing Keys ---")
	fmt.Printf("Private Key (128 hex chars):\n%s\n\n", privateKeyHex)
	fmt.Printf("Public Key (64 hex chars):\n%s\n\n", publicKeyHex)

	// Generate AES-256 encryption key
	fmt.Println("Generating AES-256 encryption key...")
	encryptionKey, err := crypto.GenerateEncryptionKey()
	if err != nil {
		log.Fatalf("Failed to generate encryption key: %v", err)
	}

	encryptionKeyHex, err := crypto.EncodeEncryptionKeyHex(encryptionKey)
	if err != nil {
		log.Fatalf("Failed to encode encryption key: %v", err)
	}

	fmt.Println("\n--- AES-256 Encryption Key ---")
	fmt.Printf("Encryption Key (64 hex chars):\n%s\n\n", encryptionKeyHex)

	// Generate UUIDs
	fmt.Println("Generating UUIDs for components...")

	gateID := idgen.GenerateGateID()
	wayID := idgen.GenerateWayID()
	rotationID := idgen.GenerateRotationID()

	fmt.Println("\n--- Component UUIDs ---")
	fmt.Printf("Gate ID:     %s\n", gateID)
	fmt.Printf("Way ID:      %s\n", wayID)
	fmt.Printf("Rotation ID: %s\n", rotationID)

	fmt.Println("\n=== IMPORTANT: Keep these keys secure! ===")
	fmt.Println("- Never commit keys to version control")
	fmt.Println("- Store private keys in a secure location")
	fmt.Println("- Use different keys for each environment")
	fmt.Println("- Back up keys in an encrypted format")
}
