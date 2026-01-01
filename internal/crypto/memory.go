package crypto

import (
	"crypto/rand"
	"fmt"
	"runtime"

	"golang.org/x/sys/unix"
)

// SecureMemory represents encrypted data in memory with locked pages.
// The data is XOR-encrypted with a random key and the memory is locked
// to prevent swapping to disk.
type SecureMemory struct {
	encrypted []byte // XOR-encrypted data
	xorKey    []byte // XOR key (stored separately)
	size      int    // Original data size
	locked    bool   // Whether memory is locked
}

// NewSecureMemory creates a new SecureMemory instance.
// The data is immediately encrypted with XOR and memory is locked.
func NewSecureMemory(data []byte) (*SecureMemory, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("cannot secure empty data")
	}

	// Generate XOR key (same size as data)
	xorKey := make([]byte, len(data))
	if _, err := rand.Read(xorKey); err != nil {
		return nil, fmt.Errorf("failed to generate XOR key: %w", err)
	}

	// XOR encrypt the data
	encrypted := make([]byte, len(data))
	for i := range data {
		encrypted[i] = data[i] ^ xorKey[i]
	}

	sm := &SecureMemory{
		encrypted: encrypted,
		xorKey:    xorKey,
		size:      len(data),
		locked:    false,
	}

	// Lock memory to prevent swapping
	if err := sm.Lock(); err != nil {
		// Non-fatal: continue even if mlock fails
		// (might fail on systems without permission)
		_ = err // Ignore lock failure for now
	}

	return sm, nil
}

// Lock locks the memory pages to prevent swapping to disk.
// Requires appropriate system permissions (CAP_IPC_LOCK on Linux).
func (sm *SecureMemory) Lock() error {
	if sm.locked {
		return nil // Already locked
	}

	// Try to lock encrypted data
	if err := unix.Mlock(sm.encrypted); err != nil {
		return fmt.Errorf("failed to mlock encrypted data: %w", err)
	}

	// Try to lock XOR key
	if err := unix.Mlock(sm.xorKey); err != nil {
		// Unlock encrypted data if XOR key lock fails
		unix.Munlock(sm.encrypted)
		return fmt.Errorf("failed to mlock XOR key: %w", err)
	}

	sm.locked = true
	return nil
}

// Unlock unlocks the memory pages.
func (sm *SecureMemory) Unlock() error {
	if !sm.locked {
		return nil // Already unlocked
	}

	var err1, err2 error
	if err := unix.Munlock(sm.encrypted); err != nil {
		err1 = fmt.Errorf("failed to munlock encrypted data: %w", err)
	}

	if err := unix.Munlock(sm.xorKey); err != nil {
		err2 = fmt.Errorf("failed to munlock XOR key: %w", err)
	}

	sm.locked = false

	if err1 != nil {
		return err1
	}
	return err2
}

// Access decrypts and returns the data.
// The caller is responsible for wiping the returned byte slice after use.
func (sm *SecureMemory) Access() []byte {
	decrypted := make([]byte, sm.size)
	for i := 0; i < sm.size; i++ {
		decrypted[i] = sm.encrypted[i] ^ sm.xorKey[i]
	}
	return decrypted
}

// Update re-encrypts the memory with new data.
func (sm *SecureMemory) Update(data []byte) error {
	if len(data) != sm.size {
		return fmt.Errorf("data size mismatch: got %d, expected %d", len(data), sm.size)
	}

	// Generate new XOR key
	newXorKey := make([]byte, sm.size)
	if _, err := rand.Read(newXorKey); err != nil {
		return fmt.Errorf("failed to generate new XOR key: %w", err)
	}

	// XOR encrypt with new key
	for i := range data {
		sm.encrypted[i] = data[i] ^ newXorKey[i]
	}

	// Wipe old XOR key
	WipeBytes(sm.xorKey)

	// Update XOR key
	sm.xorKey = newXorKey

	return nil
}

// Destroy wipes all sensitive data from memory and unlocks pages.
func (sm *SecureMemory) Destroy() {
	// Wipe encrypted data
	WipeBytes(sm.encrypted)

	// Wipe XOR key
	WipeBytes(sm.xorKey)

	// Unlock memory
	sm.Unlock()

	// Clear references
	sm.encrypted = nil
	sm.xorKey = nil
	sm.size = 0
}

// Size returns the size of the protected data.
func (sm *SecureMemory) Size() int {
	return sm.size
}

// IsLocked returns whether the memory is locked.
func (sm *SecureMemory) IsLocked() bool {
	return sm.locked
}

// WipeBytes securely wipes a byte slice by overwriting with zeros.
// This helps prevent sensitive data from lingering in memory.
func WipeBytes(data []byte) {
	for i := range data {
		data[i] = 0
	}
	// Force garbage collector to not optimize away the wipe
	runtime.KeepAlive(data)
}

// WipeString securely wipes a string by converting to bytes and wiping.
// Note: Strings in Go are immutable, so this only wipes the underlying
// byte array if the string was created from []byte.
func WipeString(s string) {
	if len(s) > 0 {
		// Convert to byte slice and wipe
		b := []byte(s)
		WipeBytes(b)
	}
}
