package crypto_test

import (
	"fmt"

	"github.com/andrinjud/the-key/internal/crypto"
)

func ExampleNewSecureMemory() {
	// Protect sensitive data in memory
	privateKey := []byte("super-secret-private-key-data")

	// Create secure memory (XOR encrypted + locked)
	secureKey, err := crypto.NewSecureMemory(privateKey)
	if err != nil {
		panic(err)
	}
	defer secureKey.Destroy() // Always destroy when done!

	// Immediately wipe original
	crypto.WipeBytes(privateKey)

	fmt.Printf("Key size: %d bytes\n", secureKey.Size())
	fmt.Printf("Memory locked: %v\n", secureKey.IsLocked())

	// Output:
	// Key size: 29 bytes
	// Memory locked: false
}

func ExampleSecureMemory_Access() {
	// Store key securely
	key := []byte("encryption-key-123")
	secureKey, _ := crypto.NewSecureMemory(key)
	defer secureKey.Destroy()

	crypto.WipeBytes(key) // Wipe original immediately

	// Later, when you need to use the key:
	decryptedKey := secureKey.Access()
	defer crypto.WipeBytes(decryptedKey) // Always wipe after use!

	// Use the key...
	fmt.Printf("Key length: %d\n", len(decryptedKey))

	// decryptedKey is automatically wiped when function exits
	// Output:
	// Key length: 18
}

func ExampleSecureMemory_Update() {
	// Initial key
	oldKey := []byte("old-key-123")
	secureKey, _ := crypto.NewSecureMemory(oldKey)
	defer secureKey.Destroy()

	// Update with new key (for key rotation)
	newKey := []byte("new-key-456")
	err := secureKey.Update(newKey)
	if err != nil {
		panic(err)
	}

	// Wipe the new key from plaintext memory
	crypto.WipeBytes(newKey)

	// Access returns the new key
	current := secureKey.Access()
	defer crypto.WipeBytes(current)

	fmt.Println("Key updated successfully")

	// Output:
	// Key updated successfully
}

func ExampleWipeBytes() {
	// Sensitive data
	password := []byte("my-secret-password")

	// Use the password...
	fmt.Printf("Password length: %d\n", len(password))

	// Wipe it from memory when done
	crypto.WipeBytes(password)

	// Now password is all zeros
	allZero := true
	for _, b := range password {
		if b != 0 {
			allZero = false
			break
		}
	}

	fmt.Printf("Password wiped: %v\n", allZero)

	// Output:
	// Password length: 18
	// Password wiped: true
}
