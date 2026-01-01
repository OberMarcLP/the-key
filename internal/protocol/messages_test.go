package protocol

import (
	"testing"
	"time"
)

func TestMarshalUnmarshal(t *testing.T) {
	original := NewHeartbeatToGate("test-gate-id", 42, "test-rotation-id")

	// Marshal
	data, err := Marshal(original)
	if err != nil {
		t.Fatalf("Failed to marshal: %v", err)
	}

	// Unmarshal
	restored := &HeartbeatToGate{}
	if err := Unmarshal(data, restored); err != nil {
		t.Fatalf("Failed to unmarshal: %v", err)
	}

	// Compare
	if restored.GateId != original.GateId {
		t.Errorf("GateId mismatch: got %s, expected %s", restored.GateId, original.GateId)
	}

	if restored.CurrentRotationEpoch != original.CurrentRotationEpoch {
		t.Errorf("RotationEpoch mismatch")
	}
}

func TestNewHeartbeatToGate(t *testing.T) {
	msg := NewHeartbeatToGate("gate-123", 10, "rotation-456")

	if msg.GateId != "gate-123" {
		t.Errorf("Unexpected gate_id: %s", msg.GateId)
	}

	if msg.CurrentRotationEpoch != 10 {
		t.Errorf("Unexpected rotation epoch: %d", msg.CurrentRotationEpoch)
	}

	if msg.CurrentRotationId != "rotation-456" {
		t.Errorf("Unexpected rotation ID: %s", msg.CurrentRotationId)
	}

	// Check timestamp is recent
	now := time.Now().Unix()
	if msg.Timestamp < now-5 || msg.Timestamp > now+5 {
		t.Errorf("Timestamp not recent: %d", msg.Timestamp)
	}

	// Check nonce exists
	if len(msg.Nonce) == 0 {
		t.Errorf("Nonce is empty")
	}
}

func TestNewHeartbeatToWay(t *testing.T) {
	msg := NewHeartbeatToWay("gate-123", "session-token-abc", 10, "rotation-token-def")

	if msg.GateId != "gate-123" {
		t.Errorf("Unexpected gate_id")
	}

	if msg.SessionToken != "session-token-abc" {
		t.Errorf("Unexpected session token")
	}

	if msg.Command != HeartbeatToWay_KEEP_ALIVE {
		t.Errorf("Unexpected command: %v", msg.Command)
	}
}

func TestNewRotationCommand(t *testing.T) {
	duration := 1 * time.Hour
	msg := NewRotationCommand("rotation-123", 42, duration)

	if msg.RotationId != "rotation-123" {
		t.Errorf("Unexpected rotation ID")
	}

	if msg.RotationEpoch != 42 {
		t.Errorf("Unexpected rotation epoch")
	}

	// Check valid_until is approximately 1 hour from now
	expectedExpiry := time.Now().Add(duration).Unix()
	diff := msg.ValidUntil - expectedExpiry
	if diff < -5 || diff > 5 {
		t.Errorf("ValidUntil not correct: got %d, expected ~%d", msg.ValidUntil, expectedExpiry)
	}
}

func TestNewEmergencyCommand(t *testing.T) {
	tests := []struct {
		cmdType  EmergencyCommand_Type
		targetID string
	}{
		{EmergencyCommand_PANIC, "gate-123"},
		{EmergencyCommand_FREEZE, ""},
		{EmergencyCommand_REVOKE, "gate-456"},
		{EmergencyCommand_RESTORE, ""},
	}

	for _, tt := range tests {
		msg := NewEmergencyCommand(tt.cmdType, tt.targetID)

		if msg.Command != tt.cmdType {
			t.Errorf("Command type mismatch: got %v, expected %v", msg.Command, tt.cmdType)
		}

		if msg.TargetId != tt.targetID {
			t.Errorf("TargetId mismatch")
		}

		if len(msg.Nonce) == 0 {
			t.Errorf("Nonce is empty")
		}
	}
}

func TestNewGateResponse(t *testing.T) {
	msg := NewGateResponse(true, 42)

	if !msg.Authenticated {
		t.Errorf("Authenticated should be true")
	}

	if msg.RotationEpoch != 42 {
		t.Errorf("Rotation epoch mismatch")
	}

	if msg.WaysStatus == nil {
		t.Errorf("WaysStatus map should be initialized")
	}

	// Test adding status
	msg.WaysStatus["way-1"] = "running"
	if msg.WaysStatus["way-1"] != "running" {
		t.Errorf("Failed to set way status")
	}
}

func TestNewWayResponse(t *testing.T) {
	lastHeartbeat := time.Now().Unix() - 5
	msg := NewWayResponse("way-123", true, lastHeartbeat, 42)

	if msg.WayId != "way-123" {
		t.Errorf("Way ID mismatch")
	}

	if !msg.ServicesRunning {
		t.Errorf("Services should be running")
	}

	if msg.LastHeartbeat != lastHeartbeat {
		t.Errorf("LastHeartbeat mismatch")
	}

	if msg.CurrentRotationEpoch != 42 {
		t.Errorf("Rotation epoch mismatch")
	}

	if !msg.RotationValid {
		t.Errorf("RotationValid should be true")
	}
}

func TestIsExpired(t *testing.T) {
	now := time.Now().Unix()
	old := now - 60 // 60 seconds ago
	recent := now - 5 // 5 seconds ago

	if !IsExpired(old, 30*time.Second) {
		t.Errorf("Old timestamp should be expired")
	}

	if IsExpired(recent, 30*time.Second) {
		t.Errorf("Recent timestamp should not be expired")
	}
}

func TestIsFuture(t *testing.T) {
	now := time.Now().Unix()
	future := now + 60 // 60 seconds in future
	recent := now + 2  // 2 seconds in future

	if !IsFuture(future, 5*time.Second) {
		t.Errorf("Future timestamp should be detected")
	}

	if IsFuture(recent, 5*time.Second) {
		t.Errorf("Recent timestamp within tolerance should not be future")
	}
}

func TestValidateTimestamp(t *testing.T) {
	now := time.Now().Unix()

	tests := []struct {
		name      string
		timestamp int64
		maxAge    time.Duration
		tolerance time.Duration
		valid     bool
	}{
		{"Current time", now, 30 * time.Second, 5 * time.Second, true},
		{"10 seconds ago", now - 10, 30 * time.Second, 5 * time.Second, true},
		{"Too old", now - 60, 30 * time.Second, 5 * time.Second, false},
		{"In future (within tolerance)", now + 2, 30 * time.Second, 5 * time.Second, true},
		{"Too far in future", now + 10, 30 * time.Second, 5 * time.Second, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			valid := ValidateTimestamp(tt.timestamp, tt.maxAge, tt.tolerance)
			if valid != tt.valid {
				t.Errorf("ValidateTimestamp = %v, expected %v", valid, tt.valid)
			}
		})
	}
}
