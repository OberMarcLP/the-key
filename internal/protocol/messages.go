// Package protocol provides protobuf message definitions and helper functions
// for The Key heartbeat, rotation, and emergency protocols.
package protocol

import (
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"
)

// Marshal serializes a protobuf message to bytes.
func Marshal(msg proto.Message) ([]byte, error) {
	data, err := proto.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal message: %w", err)
	}
	return data, nil
}

// Unmarshal deserializes bytes into a protobuf message.
func Unmarshal(data []byte, msg proto.Message) error {
	if err := proto.Unmarshal(data, msg); err != nil {
		return fmt.Errorf("failed to unmarshal message: %w", err)
	}
	return nil
}

// NewHeartbeatToGate creates a new heartbeat message to a Gate.
func NewHeartbeatToGate(gateID string, rotationEpoch uint64, rotationID string) *HeartbeatToGate {
	return &HeartbeatToGate{
		GateId:               gateID,
		Timestamp:            time.Now().Unix(),
		Nonce:                generateNonce(),
		CurrentRotationEpoch: rotationEpoch,
		CurrentRotationId:    rotationID,
		WayTargets:           make([]*EncryptedWayTarget, 0),
		Signature:            nil, // Set by caller after signing
	}
}

// NewHeartbeatToWay creates a new heartbeat message to a Way.
func NewHeartbeatToWay(gateID string, sessionToken string, rotationEpoch uint64, rotationToken string) *HeartbeatToWay {
	return &HeartbeatToWay{
		GateId:        gateID,
		SessionToken:  sessionToken,
		Timestamp:     time.Now().Unix(),
		RotationEpoch: rotationEpoch,
		RotationToken: rotationToken,
		Command:       HeartbeatToWay_KEEP_ALIVE,
		Signature:     nil, // Set by caller
	}
}

// NewRotationCommand creates a new rotation command.
func NewRotationCommand(rotationID string, rotationEpoch uint64, validDuration time.Duration) *RotationCommand {
	now := time.Now()
	return &RotationCommand{
		RotationId:      rotationID,
		Timestamp:       now.Unix(),
		ValidUntil:      now.Add(validDuration).Unix(),
		RotationEpoch:   rotationEpoch,
		Assignments:     make([]*EncryptedGateAssignment, 0),
		MasterSignature: nil, // Set by caller
	}
}

// NewEmergencyCommand creates a new emergency command.
func NewEmergencyCommand(cmdType EmergencyCommand_Type, targetID string) *EmergencyCommand {
	return &EmergencyCommand{
		Command:   cmdType,
		TargetId:  targetID,
		Timestamp: time.Now().Unix(),
		Nonce:     generateNonce(),
		Signature: nil, // Set by caller
	}
}

// NewGateResponse creates a new Gate response message.
func NewGateResponse(authenticated bool, rotationEpoch uint64) *GateResponse {
	return &GateResponse{
		Authenticated: authenticated,
		WaysStatus:    make(map[string]string),
		ServerTime:    time.Now().Unix(),
		RotationEpoch: rotationEpoch,
		Signature:     nil, // Set by caller
	}
}

// NewWayResponse creates a new Way response message.
func NewWayResponse(wayID string, servicesRunning bool, lastHeartbeat int64, rotationEpoch uint64) *WayResponse {
	return &WayResponse{
		WayId:                wayID,
		ServicesRunning:      servicesRunning,
		LastHeartbeat:        lastHeartbeat,
		CurrentRotationEpoch: rotationEpoch,
		RotationValid:        true,
		Signature:            nil, // Set by caller
	}
}

// IsExpired checks if a timestamp is older than the given duration.
func IsExpired(timestamp int64, maxAge time.Duration) bool {
	msgTime := time.Unix(timestamp, 0)
	return time.Since(msgTime) > maxAge
}

// IsFuture checks if a timestamp is in the future (anti-replay).
func IsFuture(timestamp int64, tolerance time.Duration) bool {
	msgTime := time.Unix(timestamp, 0)
	return msgTime.Sub(time.Now()) > tolerance
}

// ValidateTimestamp checks if a timestamp is within acceptable range.
// Returns true if timestamp is valid (not too old, not in future).
func ValidateTimestamp(timestamp int64, maxAge time.Duration, futureTolerance time.Duration) bool {
	if IsExpired(timestamp, maxAge) {
		return false
	}
	if IsFuture(timestamp, futureTolerance) {
		return false
	}
	return true
}

// generateNonce creates a random 16-byte nonce.
func generateNonce() []byte {
	nonce := make([]byte, 16)
	// In production, use crypto/rand
	// For now, return empty (will be filled by crypto module)
	return nonce
}
