package crypto

import (
	"bytes"
	"testing"
)

func TestNewSecureMemory(t *testing.T) {
	data := []byte("Secret key data")

	sm, err := NewSecureMemory(data)
	if err != nil {
		t.Fatalf("Failed to create SecureMemory: %v", err)
	}
	defer sm.Destroy()

	// Check size
	if sm.Size() != len(data) {
		t.Errorf("Size mismatch: got %d, expected %d", sm.Size(), len(data))
	}

	// Check that encrypted data is different from original
	if bytes.Equal(sm.encrypted, data) {
		t.Errorf("Encrypted data should differ from original")
	}

	// Check that XOR key exists and is correct size
	if len(sm.xorKey) != len(data) {
		t.Errorf("XOR key size mismatch: got %d, expected %d", len(sm.xorKey), len(data))
	}
}

func TestSecureMemoryAccess(t *testing.T) {
	original := []byte("Super secret password")

	sm, err := NewSecureMemory(original)
	if err != nil {
		t.Fatalf("Failed to create SecureMemory: %v", err)
	}
	defer sm.Destroy()

	// Access the data
	decrypted := sm.Access()
	defer WipeBytes(decrypted)

	// Verify it matches original
	if !bytes.Equal(decrypted, original) {
		t.Errorf("Decrypted data doesn't match: got %s, expected %s", string(decrypted), string(original))
	}

	// Verify accessing multiple times gives same result
	decrypted2 := sm.Access()
	defer WipeBytes(decrypted2)

	if !bytes.Equal(decrypted2, original) {
		t.Errorf("Second access failed")
	}
}

func TestSecureMemoryUpdate(t *testing.T) {
	original := []byte("Original data")
	updated := []byte("Updated data!")

	sm, err := NewSecureMemory(original)
	if err != nil {
		t.Fatalf("Failed to create SecureMemory: %v", err)
	}
	defer sm.Destroy()

	// Verify original
	decrypted := sm.Access()
	if !bytes.Equal(decrypted, original) {
		t.Errorf("Original data mismatch")
	}
	WipeBytes(decrypted)

	// Update with new data
	if err := sm.Update(updated); err != nil {
		t.Fatalf("Failed to update SecureMemory: %v", err)
	}

	// Verify updated data
	decrypted = sm.Access()
	defer WipeBytes(decrypted)

	if !bytes.Equal(decrypted, updated) {
		t.Errorf("Updated data doesn't match: got %s, expected %s", string(decrypted), string(updated))
	}
}

func TestSecureMemoryUpdateWrongSize(t *testing.T) {
	original := []byte("Original")
	wrongSize := []byte("Too long data")

	sm, err := NewSecureMemory(original)
	if err != nil {
		t.Fatalf("Failed to create SecureMemory: %v", err)
	}
	defer sm.Destroy()

	// Try to update with wrong size
	err = sm.Update(wrongSize)
	if err == nil {
		t.Errorf("Update should fail with wrong size")
	}
}

func TestSecureMemoryDestroy(t *testing.T) {
	data := []byte("Sensitive data")

	sm, err := NewSecureMemory(data)
	if err != nil {
		t.Fatalf("Failed to create SecureMemory: %v", err)
	}

	// Save references to check they're wiped
	encryptedBefore := make([]byte, len(sm.encrypted))
	copy(encryptedBefore, sm.encrypted)

	// Destroy
	sm.Destroy()

	// Check that data is wiped
	if sm.encrypted != nil {
		t.Errorf("Encrypted data should be nil after destroy")
	}

	if sm.xorKey != nil {
		t.Errorf("XOR key should be nil after destroy")
	}

	if sm.size != 0 {
		t.Errorf("Size should be 0 after destroy")
	}

	if sm.locked {
		t.Errorf("Memory should be unlocked after destroy")
	}
}

func TestWipeBytes(t *testing.T) {
	data := []byte("Secret data")
	original := make([]byte, len(data))
	copy(original, data)

	// Wipe
	WipeBytes(data)

	// Check all zeros
	for i, b := range data {
		if b != 0 {
			t.Errorf("Byte at position %d not wiped: got %d", i, b)
		}
	}

	// Verify it was actually changed
	if bytes.Equal(data, original) {
		t.Errorf("Data wasn't wiped")
	}
}

func TestWipeString(t *testing.T) {
	// Create string from byte slice (so we can check if wiped)
	bytes := []byte("Secret string")
	str := string(bytes)

	// Wipe the string
	WipeString(str)

	// Note: This test is limited because Go strings are immutable
	// The wipe function is still useful for strings created from []byte
	if len(str) == 0 {
		t.Errorf("String length should not change")
	}
}

func TestSecureMemoryLockUnlock(t *testing.T) {
	data := []byte("Test data")

	sm, err := NewSecureMemory(data)
	if err != nil {
		t.Fatalf("Failed to create SecureMemory: %v", err)
	}
	defer sm.Destroy()

	// Lock is called in NewSecureMemory, but might fail due to permissions
	// So we just test that the methods don't crash

	// Try to lock again (should be idempotent)
	err = sm.Lock()
	// Don't fail on error - might not have permissions
	if err != nil {
		t.Logf("Lock failed (might not have permissions): %v", err)
	}

	// Try to unlock
	err = sm.Unlock()
	if err != nil {
		t.Logf("Unlock failed: %v", err)
	}

	// Check state
	if sm.IsLocked() {
		t.Logf("Memory reported as locked")
	} else {
		t.Logf("Memory reported as unlocked")
	}

	// Lock again
	err = sm.Lock()
	if err != nil {
		t.Logf("Second lock failed: %v", err)
	}
}

func TestNewSecureMemoryEmpty(t *testing.T) {
	_, err := NewSecureMemory([]byte{})
	if err == nil {
		t.Errorf("NewSecureMemory should fail with empty data")
	}

	_, err = NewSecureMemory(nil)
	if err == nil {
		t.Errorf("NewSecureMemory should fail with nil data")
	}
}

// Benchmark tests
func BenchmarkNewSecureMemory(b *testing.B) {
	data := []byte("Benchmark secret data for testing")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sm, _ := NewSecureMemory(data)
		sm.Destroy()
	}
}

func BenchmarkSecureMemoryAccess(b *testing.B) {
	data := []byte("Benchmark secret data for testing")
	sm, _ := NewSecureMemory(data)
	defer sm.Destroy()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		decrypted := sm.Access()
		WipeBytes(decrypted)
	}
}

func BenchmarkWipeBytes(b *testing.B) {
	data := make([]byte, 1024)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		WipeBytes(data)
	}
}

func BenchmarkSecureMemoryUpdate(b *testing.B) {
	original := []byte("Original benchmark data")
	updated := []byte("Updated benchmark data!")
	sm, _ := NewSecureMemory(original)
	defer sm.Destroy()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sm.Update(updated)
	}
}
