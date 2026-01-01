package gate

import (
	"context"
	"testing"
	"time"

	"github.com/andrinjud/the-key/internal/config"
	"github.com/andrinjud/the-key/internal/crypto"
	"github.com/andrinjud/the-key/internal/protocol"
)

func createTestGateConfig() *config.TheGateConfig {
	// Generate test keys
	kp, _ := crypto.GenerateKeyPair()
	theKeyKP, _ := crypto.GenerateKeyPair()
	encKey, _ := crypto.GenerateEncryptionKey()

	cfg := config.DefaultTheGateConfig()
	cfg.GateID = "gate-test-123"
	cfg.Name = "Test Gate"
	cfg.KeyPair.Private = crypto.EncodePrivateKeyHex(kp.PrivateKey)
	cfg.KeyPair.Public = crypto.EncodePublicKeyHex(kp.PublicKey)
	cfg.KeyPair.EncryptionPrivate, _ = crypto.EncodeEncryptionKeyHex(encKey)
	cfg.KeyPair.EncryptionPublic, _ = crypto.EncodeEncryptionKeyHex(encKey)
	cfg.TheKeyPublicKey = crypto.EncodePublicKeyHex(theKeyKP.PublicKey)

	return cfg
}

func TestNewServer(t *testing.T) {
	cfg := createTestGateConfig()

	server, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}
	defer server.Stop()

	if server.privateKey == nil {
		t.Error("Private key is nil")
	}

	if server.publicKey == nil {
		t.Error("Public key is nil")
	}

	if server.theKeyPublicKey == nil {
		t.Error("The Key public key is nil")
	}

	if server.compressor == nil {
		t.Error("Compressor is nil")
	}
}

func TestNewServerInvalidKey(t *testing.T) {
	cfg := createTestGateConfig()
	cfg.KeyPair.Private = "invalid"

	_, err := NewServer(cfg)
	if err == nil {
		t.Error("Should fail with invalid private key")
	}
}

func TestHandleHeartbeat(t *testing.T) {
	// Generate keys for The Key
	theKeyKP, _ := crypto.GenerateKeyPair()

	cfg := createTestGateConfig()
	cfg.TheKeyPublicKey = crypto.EncodePublicKeyHex(theKeyKP.PublicKey)

	server, _ := NewServer(cfg)
	defer server.Stop()

	// Create heartbeat
	hb := protocol.NewHeartbeatToGate(cfg.GateID, 1, "rotation-test")

	// Marshal without signature, then sign
	hb.Signature = nil
	msgData, _ := protocol.Marshal(hb)
	hb.Signature = crypto.Sign(msgData, theKeyKP.PrivateKey)

	// Compress
	comp, _ := protocol.NewCompressor()
	defer comp.Close()
	compressed, _ := comp.Compress(hb)

	// Handle heartbeat
	resp, err := server.HandleHeartbeat(compressed)
	if err != nil {
		t.Fatalf("Failed to handle heartbeat: %v", err)
	}

	if !resp.Authenticated {
		t.Error("Should be authenticated")
	}

	if resp.RotationEpoch != 1 {
		t.Errorf("Rotation epoch: got %d, expected 1", resp.RotationEpoch)
	}
}

func TestHandleHeartbeatWrongGate(t *testing.T) {
	cfg := createTestGateConfig()
	server, _ := NewServer(cfg)
	defer server.Stop()

	// Create heartbeat for different gate
	hb := protocol.NewHeartbeatToGate("different-gate-id", 1, "rotation-test")

	comp, _ := protocol.NewCompressor()
	defer comp.Close()
	compressed, _ := comp.Compress(hb)

	_, err := server.HandleHeartbeat(compressed)
	if err == nil {
		t.Error("Should fail for different gate ID")
	}
}

func TestHandleHeartbeatInvalidSignature(t *testing.T) {
	cfg := createTestGateConfig()
	server, _ := NewServer(cfg)
	defer server.Stop()

	// Create heartbeat with invalid signature
	hb := protocol.NewHeartbeatToGate(cfg.GateID, 1, "rotation-test")
	hb.Signature = make([]byte, 64) // Invalid signature

	comp, _ := protocol.NewCompressor()
	defer comp.Close()
	compressed, _ := comp.Compress(hb)

	resp, err := server.HandleHeartbeat(compressed)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if resp.Authenticated {
		t.Error("Should not authenticate with invalid signature")
	}
}

func TestHandleEmergencyCommand(t *testing.T) {
	// Generate keys for The Key
	theKeyKP, _ := crypto.GenerateKeyPair()

	cfg := createTestGateConfig()
	cfg.TheKeyPublicKey = crypto.EncodePublicKeyHex(theKeyKP.PublicKey)

	server, _ := NewServer(cfg)
	defer server.Stop()

	// Create emergency command
	cmd := protocol.NewEmergencyCommand(protocol.EmergencyCommand_PANIC, "")

	// Marshal without signature, then sign
	cmd.Signature = nil
	msgData, _ := protocol.Marshal(cmd)
	cmd.Signature = crypto.Sign(msgData, theKeyKP.PrivateKey)

	// Compress
	comp, _ := protocol.NewCompressor()
	defer comp.Close()
	compressed, _ := comp.Compress(cmd)

	// Handle command
	err := server.HandleEmergencyCommand(compressed)
	if err != nil {
		t.Errorf("Failed to handle emergency command: %v", err)
	}
}

func TestHandleEmergencyCommandInvalidSignature(t *testing.T) {
	cfg := createTestGateConfig()
	server, _ := NewServer(cfg)
	defer server.Stop()

	// Create command with invalid signature
	cmd := protocol.NewEmergencyCommand(protocol.EmergencyCommand_FREEZE, "")
	cmd.Signature = make([]byte, 64)

	comp, _ := protocol.NewCompressor()
	defer comp.Close()
	compressed, _ := comp.Compress(cmd)

	err := server.HandleEmergencyCommand(compressed)
	if err == nil {
		t.Error("Should fail with invalid signature")
	}
}

func TestAddRemoveWay(t *testing.T) {
	cfg := createTestGateConfig()
	server, _ := NewServer(cfg)
	defer server.Stop()

	wayKP, _ := crypto.GenerateKeyPair()

	// Add Way
	server.AddWay("way-123", "test.onion", wayKP.PublicKey)

	server.mu.RLock()
	if len(server.ways) != 1 {
		t.Errorf("Expected 1 way, got %d", len(server.ways))
	}
	server.mu.RUnlock()

	// Remove Way
	server.RemoveWay("way-123")

	server.mu.RLock()
	if len(server.ways) != 0 {
		t.Errorf("Expected 0 ways, got %d", len(server.ways))
	}
	server.mu.RUnlock()
}

func TestGetStatus(t *testing.T) {
	cfg := createTestGateConfig()
	server, _ := NewServer(cfg)
	defer server.Stop()

	status := server.GetStatus()

	if status["gate_id"] != cfg.GateID {
		t.Error("Gate ID mismatch in status")
	}

	if status["name"] != cfg.Name {
		t.Error("Name mismatch in status")
	}

	if status["authenticated"] != false {
		t.Error("Should not be authenticated initially")
	}

	if status["connected_ways"] != 0 {
		t.Error("Should have 0 connected ways")
	}
}

func TestMonitorHeartbeat(t *testing.T) {
	cfg := createTestGateConfig()
	cfg.Heartbeat.ExpectedIntervalSeconds = 1
	cfg.Heartbeat.ToleranceSeconds = 0
	cfg.Heartbeat.MissThreshold = 2

	server, _ := NewServer(cfg)

	// Set initial heartbeat
	server.mu.Lock()
	server.lastHeartbeat = time.Now()
	server.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Start monitoring (manually add to waitgroup since we're calling directly)
	server.wg.Add(1)
	go server.monitorHeartbeat(ctx)

	// Wait for heartbeat to be missed
	time.Sleep(2 * time.Second)

	server.mu.RLock()
	misses := server.heartbeatMisses
	server.mu.RUnlock()

	if misses < 1 {
		t.Errorf("Expected at least 1 miss, got %d", misses)
	}

	// Stop server cleanly
	server.Stop()
}

func TestCreateResponse(t *testing.T) {
	cfg := createTestGateConfig()
	server, _ := NewServer(cfg)
	defer server.Stop()

	// Set some state
	server.mu.Lock()
	server.currentEpoch = 42
	server.mu.Unlock()

	// Add a Way
	wayKP, _ := crypto.GenerateKeyPair()
	server.AddWay("way-1", "test.onion", wayKP.PublicKey)

	// Create response
	resp := server.createResponse(true)

	if !resp.Authenticated {
		t.Error("Response should be authenticated")
	}

	if resp.RotationEpoch != 42 {
		t.Errorf("Epoch: got %d, expected 42", resp.RotationEpoch)
	}

	if len(resp.WaysStatus) != 1 {
		t.Errorf("Expected 1 way status, got %d", len(resp.WaysStatus))
	}

	if len(resp.Signature) != 64 {
		t.Error("Response should be signed")
	}
}

func TestStartStop(t *testing.T) {
	cfg := createTestGateConfig()
	server, _ := NewServer(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	// Start in background
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Start(ctx)
	}()

	// Let it run briefly
	time.Sleep(500 * time.Millisecond)

	// Stop
	server.Stop()

	// Wait for completion
	select {
	case <-errCh:
		// Success
	case <-time.After(2 * time.Second):
		t.Error("Timeout waiting for server to stop")
	}
}
