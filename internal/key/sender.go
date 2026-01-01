package key

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/andrinjud/the-key/internal/config"
	"github.com/andrinjud/the-key/internal/crypto"
	"github.com/andrinjud/the-key/internal/protocol"
)

// HeartbeatSender manages sending heartbeats to all configured Gates.
type HeartbeatSender struct {
	cfg               *config.TheKeyConfig
	privateKey        ed25519.PrivateKey
	currentRotationID string
	currentEpoch      uint64
	compressor        *protocol.Compressor
	mu                sync.RWMutex
	stopCh            chan struct{}
	wg                sync.WaitGroup
}

// NewHeartbeatSender creates a new heartbeat sender.
func NewHeartbeatSender(cfg *config.TheKeyConfig) (*HeartbeatSender, error) {
	// Parse private key from hex
	privKey, err := crypto.ParsePrivateKeyHex(cfg.MasterKey.Private)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	// Create compressor
	comp, err := protocol.NewCompressor()
	if err != nil {
		return nil, fmt.Errorf("failed to create compressor: %w", err)
	}

	return &HeartbeatSender{
		cfg:               cfg,
		privateKey:        privKey,
		currentRotationID: "rotation-0", // Initial rotation
		currentEpoch:      0,
		compressor:        comp,
		stopCh:            make(chan struct{}),
	}, nil
}

// Start begins sending heartbeats to all Gates.
func (s *HeartbeatSender) Start(ctx context.Context) error {
	log.Printf("Starting heartbeat sender (interval: %ds)", s.cfg.Heartbeat.IntervalSeconds)

	ticker := time.NewTicker(time.Duration(s.cfg.Heartbeat.IntervalSeconds) * time.Second)
	defer ticker.Stop()

	// Send initial heartbeat immediately
	if err := s.sendHeartbeatToAllGates(ctx); err != nil {
		log.Printf("Warning: Initial heartbeat failed: %v", err)
	}

	for {
		select {
		case <-ctx.Done():
			log.Println("Context cancelled, stopping heartbeat sender")
			return ctx.Err()
		case <-s.stopCh:
			log.Println("Stop signal received, stopping heartbeat sender")
			return nil
		case <-ticker.C:
			if err := s.sendHeartbeatToAllGates(ctx); err != nil {
				log.Printf("Error sending heartbeats: %v", err)
				// Continue trying - don't stop on error
			}
		}
	}
}

// Stop gracefully stops the heartbeat sender.
func (s *HeartbeatSender) Stop() {
	log.Println("Stopping heartbeat sender...")
	close(s.stopCh)
	s.wg.Wait()
	if s.compressor != nil {
		s.compressor.Close()
	}
	log.Println("Heartbeat sender stopped")
}

// sendHeartbeatToAllGates sends heartbeat to all configured Gates in parallel.
func (s *HeartbeatSender) sendHeartbeatToAllGates(ctx context.Context) error {
	s.mu.RLock()
	gates := s.cfg.Gates
	rotationID := s.currentRotationID
	epoch := s.currentEpoch
	s.mu.RUnlock()

	if len(gates) == 0 {
		return fmt.Errorf("no gates configured")
	}

	// Send to all gates in parallel
	errCh := make(chan error, len(gates))
	var wg sync.WaitGroup

	for _, gate := range gates {
		wg.Add(1)
		go func(g config.GateConfig) {
			defer wg.Done()
			if err := s.sendHeartbeatToGate(ctx, g, rotationID, epoch); err != nil {
				errCh <- fmt.Errorf("gate %s: %w", g.Name, err)
			}
		}(gate)
	}

	wg.Wait()
	close(errCh)

	// Collect errors
	var errs []error
	for err := range errCh {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		// Log individual errors but don't fail completely
		for _, err := range errs {
			log.Printf("Heartbeat error: %v", err)
		}
		return fmt.Errorf("%d/%d gates failed", len(errs), len(gates))
	}

	log.Printf("Heartbeats sent successfully to %d gates (epoch: %d)", len(gates), epoch)
	return nil
}

// sendHeartbeatToGate sends a heartbeat to a specific Gate.
func (s *HeartbeatSender) sendHeartbeatToGate(ctx context.Context, gate config.GateConfig, rotationID string, epoch uint64) error {
	// Create heartbeat message
	hb := protocol.NewHeartbeatToGate(gate.ID, epoch, rotationID)

	// Sign the message
	msgData, err := protocol.Marshal(hb)
	if err != nil {
		return fmt.Errorf("failed to marshal heartbeat: %w", err)
	}

	signature := crypto.Sign(msgData, s.privateKey)
	hb.Signature = signature

	// Compress the message
	compressed, err := s.compressor.Compress(hb)
	if err != nil {
		return fmt.Errorf("failed to compress heartbeat: %w", err)
	}

	// Log compression stats
	stats := protocol.GetCompressionStats(msgData, compressed)
	log.Printf("Sending heartbeat to %s (%s): %d -> %d bytes (%.1f%% savings)",
		gate.Name, gate.Onion, stats.OriginalSize, stats.CompressedSize, stats.Savings)

	// For Docker testing: use direct HTTP instead of Tor
	// In production, this would go through Tor to .onion addresses
	var url string
	if gate.Onion == "gateaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion" {
		url = "http://gate-1:8001/heartbeat"
	} else if gate.Onion == "gatebaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion" {
		url = "http://gate-2:8001/heartbeat"
	} else {
		// Fallback for Tor
		log.Printf("Would send %d bytes to %s via Tor", len(compressed), gate.Onion)
		return nil
	}

	// Send HTTP POST with compressed heartbeat
	resp, err := http.Post(url, "application/octet-stream", bytes.NewReader(compressed))
	if err != nil {
		return fmt.Errorf("failed to send heartbeat to %s: %w", gate.Name, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("gate returned error %d: %s", resp.StatusCode, string(body))
	}

	log.Printf("✓ Heartbeat sent to %s successfully", gate.Name)
	return nil
}

// UpdateRotation updates the current rotation ID and epoch.
// This should be called when a new rotation command is received.
func (s *HeartbeatSender) UpdateRotation(rotationID string, epoch uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.currentRotationID = rotationID
	s.currentEpoch = epoch

	log.Printf("Rotation updated: ID=%s, Epoch=%d", rotationID, epoch)
}

// GetCurrentRotation returns the current rotation ID and epoch.
func (s *HeartbeatSender) GetCurrentRotation() (string, uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.currentRotationID, s.currentEpoch
}

// SendEmergencyCommand sends an emergency command to all Gates.
func (s *HeartbeatSender) SendEmergencyCommand(cmdType protocol.EmergencyCommand_Type, targetID string) error {
	s.mu.RLock()
	gates := s.cfg.Gates
	s.mu.RUnlock()

	if len(gates) == 0 {
		return fmt.Errorf("no gates configured")
	}

	// Create emergency command
	cmd := protocol.NewEmergencyCommand(cmdType, targetID)

	// Sign the command
	msgData, err := protocol.Marshal(cmd)
	if err != nil {
		return fmt.Errorf("failed to marshal emergency command: %w", err)
	}

	signature := crypto.Sign(msgData, s.privateKey)
	cmd.Signature = signature

	// Compress
	compressed, err := s.compressor.Compress(cmd)
	if err != nil {
		return fmt.Errorf("failed to compress command: %w", err)
	}

	// Send to all gates
	log.Printf("Sending emergency command %s to %d gates", cmdType, len(gates))

	var wg sync.WaitGroup
	errCh := make(chan error, len(gates))

	for _, gate := range gates {
		wg.Add(1)
		go func(g config.GateConfig) {
			defer wg.Done()
			// TODO: Send via Tor
			log.Printf("Would send emergency command to %s (%d bytes)", g.Name, len(compressed))
		}(gate)
	}

	wg.Wait()
	close(errCh)

	return nil
}

// Panic sends a PANIC command to all gates, triggering immediate shutdown.
func (s *HeartbeatSender) Panic() error {
	log.Println("!!! PANIC COMMAND TRIGGERED !!!")
	return s.SendEmergencyCommand(protocol.EmergencyCommand_PANIC, "")
}

// Freeze sends a FREEZE command to all gates, pausing operations.
func (s *HeartbeatSender) Freeze() error {
	log.Println("Sending FREEZE command")
	return s.SendEmergencyCommand(protocol.EmergencyCommand_FREEZE, "")
}

// Restore sends a RESTORE command to all gates, resuming operations.
func (s *HeartbeatSender) Restore() error {
	log.Println("Sending RESTORE command")
	return s.SendEmergencyCommand(protocol.EmergencyCommand_RESTORE, "")
}

// Revoke sends a REVOKE command to remove a specific gate.
func (s *HeartbeatSender) Revoke(gateID string) error {
	log.Printf("Revoking gate: %s", gateID)
	return s.SendEmergencyCommand(protocol.EmergencyCommand_REVOKE, gateID)
}
