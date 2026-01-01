package way

import (
	"context"
	"testing"
	"time"

	"github.com/andrinjud/the-key/internal/config"
	"github.com/andrinjud/the-key/internal/crypto"
	"github.com/andrinjud/the-key/internal/protocol"
)

func createTestWayConfig() *config.TheWayConfig {
	// Generate test keys
	kp, _ := crypto.GenerateKeyPair()
	theKeyKP, _ := crypto.GenerateKeyPair()

	cfg := config.DefaultTheWayConfig()
	cfg.WayID = "way-test-123"
	cfg.Name = "Test Way"
	cfg.KeyPair.Private = crypto.EncodePrivateKeyHex(kp.PrivateKey)
	cfg.KeyPair.Public = crypto.EncodePublicKeyHex(kp.PublicKey)
	cfg.AuthorizedKeys.TheKey = crypto.EncodePublicKeyHex(theKeyKP.PublicKey)

	// Add test services (using echo commands for testing)
	cfg.Services = []config.ServiceConfig{
		{
			Name:         "test-service",
			Type:         "process",
			StartCommand: "echo 'service started'",
			StopCommand:  "echo 'service stopped'",
		},
	}

	return cfg
}

func TestNewController(t *testing.T) {
	cfg := createTestWayConfig()

	controller, err := NewController(cfg)
	if err != nil {
		t.Fatalf("Failed to create controller: %v", err)
	}
	defer controller.Stop()

	if controller.privateKey == nil {
		t.Error("Private key is nil")
	}

	if controller.publicKey == nil {
		t.Error("Public key is nil")
	}

	if controller.theKeyPublicKey == nil {
		t.Error("The Key public key is nil")
	}

	if controller.compressor == nil {
		t.Error("Compressor is nil")
	}

	if len(controller.services) != 1 {
		t.Errorf("Expected 1 service, got %d", len(controller.services))
	}
}

func TestNewControllerInvalidKey(t *testing.T) {
	cfg := createTestWayConfig()
	cfg.KeyPair.Private = "invalid"

	_, err := NewController(cfg)
	if err == nil {
		t.Error("Should fail with invalid private key")
	}
}

func TestHandleHeartbeat(t *testing.T) {
	cfg := createTestWayConfig()
	controller, _ := NewController(cfg)
	defer controller.Stop()

	// Create heartbeat
	hb := protocol.NewHeartbeatToWay("gate-123", "session-token", 1, "rotation-token")

	// For testing, we'll use a dummy signature (Gate verification not implemented yet)
	hb.Signature = make([]byte, 64)

	// Compress
	comp, _ := protocol.NewCompressor()
	defer comp.Close()
	compressed, _ := comp.Compress(hb)

	// Handle heartbeat
	resp, err := controller.HandleHeartbeat(compressed)
	if err != nil {
		t.Fatalf("Failed to handle heartbeat: %v", err)
	}

	if resp.WayId != cfg.WayID {
		t.Errorf("Way ID mismatch: got %s, expected %s", resp.WayId, cfg.WayID)
	}

	// Check that last heartbeat was updated
	controller.mu.RLock()
	lastHB := controller.lastHeartbeat
	controller.mu.RUnlock()

	if lastHB.IsZero() {
		t.Error("Last heartbeat should be set")
	}
}

func TestHandleEmergencyCommand(t *testing.T) {
	// Generate keys for The Key
	theKeyKP, _ := crypto.GenerateKeyPair()

	cfg := createTestWayConfig()
	cfg.AuthorizedKeys.TheKey = crypto.EncodePublicKeyHex(theKeyKP.PublicKey)

	controller, _ := NewController(cfg)
	defer controller.Stop()

	// Create emergency command
	cmd := protocol.NewEmergencyCommand(protocol.EmergencyCommand_PANIC, "")

	// Sign
	cmd.Signature = nil
	msgData, _ := protocol.Marshal(cmd)
	cmd.Signature = crypto.Sign(msgData, theKeyKP.PrivateKey)

	// Compress
	comp, _ := protocol.NewCompressor()
	defer comp.Close()
	compressed, _ := comp.Compress(cmd)

	// Handle command
	err := controller.HandleEmergencyCommand(compressed)
	if err != nil {
		t.Errorf("Failed to handle emergency command: %v", err)
	}
}

func TestHandleEmergencyCommandInvalidSignature(t *testing.T) {
	cfg := createTestWayConfig()
	controller, _ := NewController(cfg)
	defer controller.Stop()

	// Create command with invalid signature
	cmd := protocol.NewEmergencyCommand(protocol.EmergencyCommand_FREEZE, "")
	cmd.Signature = make([]byte, 64)

	comp, _ := protocol.NewCompressor()
	defer comp.Close()
	compressed, _ := comp.Compress(cmd)

	err := controller.HandleEmergencyCommand(compressed)
	if err == nil {
		t.Error("Should fail with invalid signature")
	}
}

func TestStartStopService(t *testing.T) {
	cfg := createTestWayConfig()
	controller, _ := NewController(cfg)
	defer controller.Stop()

	// Start services
	err := controller.StartAllServices()
	if err != nil {
		t.Errorf("Failed to start services: %v", err)
	}

	controller.servicesMu.RLock()
	svc := controller.services["test-service"]
	controller.servicesMu.RUnlock()

	svc.mu.RLock()
	running := svc.Running
	svc.mu.RUnlock()

	if !running {
		t.Error("Service should be running")
	}

	// Stop services
	err = controller.StopAllServices()
	if err != nil {
		t.Errorf("Failed to stop services: %v", err)
	}

	svc.mu.RLock()
	running = svc.Running
	svc.mu.RUnlock()

	if running {
		t.Error("Service should not be running")
	}
}

func TestHeartbeatTimeout(t *testing.T) {
	cfg := createTestWayConfig()
	cfg.Heartbeat.TimeoutSeconds = 1
	cfg.Heartbeat.CheckIntervalSeconds = 1

	controller, _ := NewController(cfg)

	// Set heartbeat to past time
	controller.mu.Lock()
	controller.lastHeartbeat = time.Now().Add(-2 * time.Second)
	controller.servicesRunning = true
	controller.mu.Unlock()

	// Check timeout
	controller.checkHeartbeatTimeout()

	controller.mu.RLock()
	servicesRunning := controller.servicesRunning
	controller.mu.RUnlock()

	if servicesRunning {
		t.Error("Services should have been stopped due to timeout")
	}

	controller.Stop()
}

func TestMonitorHeartbeat(t *testing.T) {
	cfg := createTestWayConfig()
	cfg.Heartbeat.TimeoutSeconds = 1
	cfg.Heartbeat.CheckIntervalSeconds = 1

	controller, _ := NewController(cfg)

	// Set heartbeat and services running
	controller.mu.Lock()
	controller.lastHeartbeat = time.Now()
	controller.servicesRunning = true
	controller.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Start monitoring
	controller.wg.Add(1)
	go controller.monitorHeartbeat(ctx)

	// Wait for timeout to occur
	time.Sleep(2 * time.Second)

	controller.mu.RLock()
	servicesRunning := controller.servicesRunning
	controller.mu.RUnlock()

	if servicesRunning {
		t.Error("Services should have been stopped due to heartbeat timeout")
	}

	controller.Stop()
}

func TestGetStatus(t *testing.T) {
	cfg := createTestWayConfig()
	controller, _ := NewController(cfg)
	defer controller.Stop()

	status := controller.GetStatus()

	if status["way_id"] != cfg.WayID {
		t.Error("Way ID mismatch in status")
	}

	if status["name"] != cfg.Name {
		t.Error("Name mismatch in status")
	}

	if status["services_running"] != false {
		t.Error("Services should not be running initially")
	}

	services := status["services"].(map[string]bool)
	if len(services) != 1 {
		t.Errorf("Expected 1 service, got %d", len(services))
	}
}

func TestCreateResponse(t *testing.T) {
	cfg := createTestWayConfig()
	controller, _ := NewController(cfg)
	defer controller.Stop()

	// Set some state
	controller.mu.Lock()
	controller.lastHeartbeat = time.Now()
	controller.servicesRunning = true
	controller.currentEpoch = 42
	controller.mu.Unlock()

	// Create response
	resp := controller.createResponse()

	if resp.WayId != cfg.WayID {
		t.Errorf("Way ID mismatch in response")
	}

	if !resp.ServicesRunning {
		t.Error("Services should be marked as running in response")
	}

	if resp.CurrentRotationEpoch != 42 {
		t.Errorf("Epoch mismatch: got %d, expected 42", resp.CurrentRotationEpoch)
	}

	if len(resp.Signature) != 64 {
		t.Error("Response should be signed")
	}
}

func TestStartStop(t *testing.T) {
	cfg := createTestWayConfig()
	controller, _ := NewController(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	// Start in background
	errCh := make(chan error, 1)
	go func() {
		errCh <- controller.Start(ctx)
	}()

	// Let it run briefly
	time.Sleep(500 * time.Millisecond)

	// Stop
	controller.Stop()

	// Wait for completion
	select {
	case <-errCh:
		// Success
	case <-time.After(2 * time.Second):
		t.Error("Timeout waiting for controller to stop")
	}
}
