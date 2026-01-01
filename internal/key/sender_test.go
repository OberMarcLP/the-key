package key

import (
	"context"
	"testing"
	"time"

	"github.com/andrinjud/the-key/internal/config"
	"github.com/andrinjud/the-key/internal/crypto"
	"github.com/andrinjud/the-key/internal/protocol"
)

func createTestConfig() *config.TheKeyConfig {
	// Generate a test key pair
	kp, _ := crypto.GenerateKeyPair()

	cfg := config.DefaultTheKeyConfig()
	cfg.MasterKey.Private = crypto.EncodePrivateKeyHex(kp.PrivateKey)
	cfg.MasterKey.Public = crypto.EncodePublicKeyHex(kp.PublicKey)

	// Add test gates
	cfg.Gates = []config.GateConfig{
		{
			ID:        "gate-1",
			Name:      "Test Gate 1",
			Onion:     "abcdefghijklmnop.onion",
			PublicKey: crypto.EncodePublicKeyHex(kp.PublicKey),
		},
		{
			ID:        "gate-2",
			Name:      "Test Gate 2",
			Onion:     "qrstuvwxyz234567.onion",
			PublicKey: crypto.EncodePublicKeyHex(kp.PublicKey),
		},
	}

	return cfg
}

func TestNewHeartbeatSender(t *testing.T) {
	cfg := createTestConfig()

	sender, err := NewHeartbeatSender(cfg)
	if err != nil {
		t.Fatalf("Failed to create sender: %v", err)
	}
	defer sender.Stop()

	if sender.privateKey == nil {
		t.Error("Private key is nil")
	}

	if sender.compressor == nil {
		t.Error("Compressor is nil")
	}

	if sender.currentRotationID == "" {
		t.Error("Current rotation ID is empty")
	}
}

func TestNewHeartbeatSenderInvalidKey(t *testing.T) {
	cfg := createTestConfig()
	cfg.MasterKey.Private = "invalid"

	_, err := NewHeartbeatSender(cfg)
	if err == nil {
		t.Error("Should fail with invalid private key")
	}
}

func TestUpdateRotation(t *testing.T) {
	cfg := createTestConfig()
	sender, _ := NewHeartbeatSender(cfg)
	defer sender.Stop()

	// Initial rotation
	rotID, epoch := sender.GetCurrentRotation()
	if rotID != "rotation-0" {
		t.Errorf("Initial rotation ID: got %s, expected rotation-0", rotID)
	}
	if epoch != 0 {
		t.Errorf("Initial epoch: got %d, expected 0", epoch)
	}

	// Update rotation
	sender.UpdateRotation("rotation-123", 42)

	rotID, epoch = sender.GetCurrentRotation()
	if rotID != "rotation-123" {
		t.Errorf("Updated rotation ID: got %s, expected rotation-123", rotID)
	}
	if epoch != 42 {
		t.Errorf("Updated epoch: got %d, expected 42", epoch)
	}
}

func TestSendHeartbeatToGate(t *testing.T) {
	cfg := createTestConfig()
	sender, err := NewHeartbeatSender(cfg)
	if err != nil {
		t.Fatalf("Failed to create sender: %v", err)
	}
	defer sender.Stop()

	ctx := context.Background()
	gate := cfg.Gates[0]

	// This will log but not actually send (no Tor implementation yet)
	err = sender.sendHeartbeatToGate(ctx, gate, "rotation-1", 1)
	if err != nil {
		t.Errorf("Failed to send heartbeat: %v", err)
	}
}

func TestSendHeartbeatToAllGates(t *testing.T) {
	cfg := createTestConfig()
	sender, err := NewHeartbeatSender(cfg)
	if err != nil {
		t.Fatalf("Failed to create sender: %v", err)
	}
	defer sender.Stop()

	ctx := context.Background()

	// Should succeed (will log but not actually send)
	err = sender.sendHeartbeatToAllGates(ctx)
	if err != nil {
		t.Errorf("Failed to send heartbeats: %v", err)
	}
}

func TestSendHeartbeatNoGates(t *testing.T) {
	cfg := createTestConfig()
	cfg.Gates = []config.GateConfig{} // No gates

	sender, _ := NewHeartbeatSender(cfg)
	defer sender.Stop()

	ctx := context.Background()
	err := sender.sendHeartbeatToAllGates(ctx)
	if err == nil {
		t.Error("Should fail with no gates configured")
	}
}

func TestStartStop(t *testing.T) {
	cfg := createTestConfig()
	cfg.Heartbeat.IntervalSeconds = 1 // Fast interval for testing

	sender, err := NewHeartbeatSender(cfg)
	if err != nil {
		t.Fatalf("Failed to create sender: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Start in background
	errCh := make(chan error, 1)
	go func() {
		errCh <- sender.Start(ctx)
	}()

	// Let it run for a bit
	time.Sleep(2 * time.Second)

	// Stop
	sender.Stop()

	// Wait for completion
	select {
	case err := <-errCh:
		if err != nil && err != context.DeadlineExceeded {
			t.Errorf("Unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("Timeout waiting for sender to stop")
	}
}

func TestEmergencyCommands(t *testing.T) {
	cfg := createTestConfig()
	sender, _ := NewHeartbeatSender(cfg)
	defer sender.Stop()

	tests := []struct {
		name    string
		fn      func() error
		cmdType protocol.EmergencyCommand_Type
	}{
		{"Panic", sender.Panic, protocol.EmergencyCommand_PANIC},
		{"Freeze", sender.Freeze, protocol.EmergencyCommand_FREEZE},
		{"Restore", sender.Restore, protocol.EmergencyCommand_RESTORE},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.fn()
			if err != nil {
				t.Errorf("Failed to send %s: %v", tt.name, err)
			}
		})
	}
}

func TestRevoke(t *testing.T) {
	cfg := createTestConfig()
	sender, _ := NewHeartbeatSender(cfg)
	defer sender.Stop()

	err := sender.Revoke("gate-123")
	if err != nil {
		t.Errorf("Failed to revoke: %v", err)
	}
}

func TestSendEmergencyCommandNoGates(t *testing.T) {
	cfg := createTestConfig()
	cfg.Gates = []config.GateConfig{}

	sender, _ := NewHeartbeatSender(cfg)
	defer sender.Stop()

	err := sender.SendEmergencyCommand(protocol.EmergencyCommand_PANIC, "")
	if err == nil {
		t.Error("Should fail with no gates configured")
	}
}

func TestConcurrentRotationUpdate(t *testing.T) {
	cfg := createTestConfig()
	sender, _ := NewHeartbeatSender(cfg)
	defer sender.Stop()

	// Update rotation concurrently
	done := make(chan bool, 10)
	for i := 0; i < 10; i++ {
		go func(n int) {
			sender.UpdateRotation(string(rune('A'+n)), uint64(n))
			done <- true
		}(i)
	}

	// Wait for all to complete
	for i := 0; i < 10; i++ {
		<-done
	}

	// Should have one of the values
	rotID, epoch := sender.GetCurrentRotation()
	if rotID == "" || epoch < 0 || epoch > 9 {
		t.Errorf("Unexpected rotation state: ID=%s, Epoch=%d", rotID, epoch)
	}
}
