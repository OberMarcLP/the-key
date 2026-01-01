package crypto

import (
	"crypto/ed25519"
	"fmt"
)

// Sign signs a message using Ed25519 private key.
// Returns the signature (64 bytes).
func Sign(message []byte, privateKey ed25519.PrivateKey) []byte {
	return ed25519.Sign(privateKey, message)
}

// Verify verifies an Ed25519 signature.
// Returns true if signature is valid, false otherwise.
func Verify(message []byte, signature []byte, publicKey ed25519.PublicKey) bool {
	return ed25519.Verify(publicKey, message, signature)
}

// SignString signs a string message using Ed25519 private key.
// Convenience wrapper around Sign() for string messages.
func SignString(message string, privateKey ed25519.PrivateKey) []byte {
	return Sign([]byte(message), privateKey)
}

// VerifyString verifies a signature for a string message.
// Convenience wrapper around Verify() for string messages.
func VerifyString(message string, signature []byte, publicKey ed25519.PublicKey) bool {
	return Verify([]byte(message), signature, publicKey)
}

// SignMultiple signs multiple messages concatenated together.
// Useful for signing structured data like "gate_id + timestamp + nonce".
func SignMultiple(privateKey ed25519.PrivateKey, messages ...[]byte) ([]byte, error) {
	if len(messages) == 0 {
		return nil, fmt.Errorf("no messages provided")
	}

	// Concatenate all messages
	var combined []byte
	for _, msg := range messages {
		combined = append(combined, msg...)
	}

	return Sign(combined, privateKey), nil
}

// VerifyMultiple verifies a signature for multiple concatenated messages.
func VerifyMultiple(publicKey ed25519.PublicKey, signature []byte, messages ...[]byte) (bool, error) {
	if len(messages) == 0 {
		return false, fmt.Errorf("no messages provided")
	}

	// Concatenate all messages
	var combined []byte
	for _, msg := range messages {
		combined = append(combined, msg...)
	}

	return Verify(combined, signature, publicKey), nil
}
