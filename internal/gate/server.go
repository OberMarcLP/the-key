package gate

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

// Server represents The Gate relay server.
type Server struct {
	cfg             *config.TheGateConfig
	privateKey      ed25519.PrivateKey
	publicKey       ed25519.PublicKey
	theKeyPublicKey ed25519.PublicKey
	compressor      *protocol.Compressor

	// Heartbeat tracking
	lastHeartbeat     time.Time
	heartbeatMisses   int
	currentRotation   string
	currentEpoch      uint64
	authenticated     bool
	mu                sync.RWMutex

	// Way tracking
	ways map[string]*WayConnection

	stopCh chan struct{}
	wg     sync.WaitGroup
}

// WayConnection represents a connection to a Way.
type WayConnection struct {
	ID              string
	Onion           string
	PublicKey       ed25519.PublicKey
	SessionToken    string
	RotationToken   string
	LastForwarded   time.Time
	Active          bool
	mu              sync.RWMutex
}

// NewServer creates a new Gate server.
func NewServer(cfg *config.TheGateConfig) (*Server, error) {
	// Parse keys
	privKey, err := crypto.ParsePrivateKeyHex(cfg.KeyPair.Private)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	pubKey, err := crypto.ParsePublicKeyHex(cfg.KeyPair.Public)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	theKeyPubKey, err := crypto.ParsePublicKeyHex(cfg.TheKeyPublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse The Key public key: %w", err)
	}

	// Create compressor
	comp, err := protocol.NewCompressor()
	if err != nil {
		return nil, fmt.Errorf("failed to create compressor: %w", err)
	}

	return &Server{
		cfg:             cfg,
		privateKey:      privKey,
		publicKey:       pubKey,
		theKeyPublicKey: theKeyPubKey,
		compressor:      comp,
		ways:            make(map[string]*WayConnection),
		stopCh:          make(chan struct{}),
	}, nil
}

// Start begins the Gate server.
func (s *Server) Start(ctx context.Context) error {
	log.Printf("Starting Gate server: %s (%s)", s.cfg.Name, s.cfg.GateID)
	log.Printf("Listening on port: %d", s.cfg.Server.ListenPort)
	log.Printf("Max connections: %d", s.cfg.Server.MaxConnections)

	// Start heartbeat monitor
	s.wg.Add(1)
	go s.monitorHeartbeat(ctx)

	// Start HTTP server for Docker testing
	// In production, this would be a Tor hidden service
	mux := http.NewServeMux()
	mux.HandleFunc("/heartbeat", s.handleHeartbeatHTTP)

	httpServer := &http.Server{
		Addr:    fmt.Sprintf(":%d", s.cfg.Server.ListenPort),
		Handler: mux,
	}

	// Start server in background
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		log.Printf("HTTP server listening on port %d", s.cfg.Server.ListenPort)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("HTTP server error: %v", err)
		}
	}()

	log.Println("Gate server started (HTTP mode for Docker testing)")

	<-ctx.Done()

	// Shutdown HTTP server
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	httpServer.Shutdown(shutdownCtx)

	return ctx.Err()
}

// Stop gracefully stops the Gate server.
func (s *Server) Stop() {
	log.Println("Stopping Gate server...")
	close(s.stopCh)
	s.wg.Wait()
	if s.compressor != nil {
		s.compressor.Close()
	}
	log.Println("Gate server stopped")
}

// handleHeartbeatHTTP is the HTTP handler for receiving heartbeats.
func (s *Server) handleHeartbeatHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Read compressed heartbeat data
	compressedData, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return
	}

	// Process heartbeat
	resp, err := s.HandleHeartbeat(compressedData)
	if err != nil {
		log.Printf("Heartbeat processing error: %v", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Return response
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `{"authenticated":%t,"rotation_epoch":%d}`, resp.Authenticated, resp.RotationEpoch)
}

// HandleHeartbeat processes an incoming heartbeat from The Key.
func (s *Server) HandleHeartbeat(compressedData []byte) (*protocol.GateResponse, error) {
	// Decompress
	hb := &protocol.HeartbeatToGate{}
	if err := s.compressor.Decompress(compressedData, hb); err != nil {
		return nil, fmt.Errorf("failed to decompress heartbeat: %w", err)
	}

	// Verify this heartbeat is for us
	if hb.GateId != s.cfg.GateID {
		return nil, fmt.Errorf("heartbeat for different gate: %s", hb.GateId)
	}

	// Verify signature
	signature := hb.Signature
	hb.Signature = nil
	msgData, err := protocol.Marshal(hb)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal for verification: %w", err)
	}

	if !crypto.Verify(msgData, signature, s.theKeyPublicKey) {
		log.Println("Invalid signature on heartbeat!")
		hb.Signature = signature
		return s.createResponse(false), nil
	}
	hb.Signature = signature

	// Verify timestamp
	if !protocol.ValidateTimestamp(hb.Timestamp, 60*time.Second, 10*time.Second) {
		return nil, fmt.Errorf("invalid timestamp: %d", hb.Timestamp)
	}

	// Update state
	s.mu.Lock()
	s.lastHeartbeat = time.Now()
	s.heartbeatMisses = 0
	s.authenticated = true
	s.currentRotation = hb.CurrentRotationId
	s.currentEpoch = hb.CurrentRotationEpoch
	s.mu.Unlock()

	log.Printf("Heartbeat received: epoch=%d, rotation=%s, ways=%d",
		hb.CurrentRotationEpoch, hb.CurrentRotationId, len(hb.WayTargets))

	// Forward to Ways
	if err := s.forwardToWays(hb); err != nil {
		log.Printf("Error forwarding to Ways: %v", err)
	}

	// Create response
	return s.createResponse(true), nil
}

// HandleEmergencyCommand processes emergency commands from The Key.
func (s *Server) HandleEmergencyCommand(compressedData []byte) error {
	// Decompress
	cmd := &protocol.EmergencyCommand{}
	if err := s.compressor.Decompress(compressedData, cmd); err != nil {
		return fmt.Errorf("failed to decompress command: %w", err)
	}

	// Verify signature
	signature := cmd.Signature
	cmd.Signature = nil
	msgData, err := protocol.Marshal(cmd)
	if err != nil {
		return fmt.Errorf("failed to marshal for verification: %w", err)
	}

	if !crypto.Verify(msgData, signature, s.theKeyPublicKey) {
		return fmt.Errorf("invalid signature on emergency command")
	}
	cmd.Signature = signature

	log.Printf("Emergency command received: %s (target: %s)", cmd.Command, cmd.TargetId)

	// Forward to all Ways
	return s.forwardEmergencyCommand(cmd)
}

// forwardToWays forwards heartbeat to all assigned Ways.
func (s *Server) forwardToWays(hb *protocol.HeartbeatToGate) error {
	// For Docker MVP: Always forward to way-1 for testing
	// In production, this would only forward to encrypted targets
	if len(hb.WayTargets) == 0 {
		// No encrypted targets, but forward to way-1 for Docker testing
		return s.forwardToWay(nil, hb.CurrentRotationEpoch)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, len(hb.WayTargets))

	for _, target := range hb.WayTargets {
		wg.Add(1)
		go func(t *protocol.EncryptedWayTarget) {
			defer wg.Done()
			if err := s.forwardToWay(t, hb.CurrentRotationEpoch); err != nil {
				errCh <- err
			}
		}(target)
	}

	wg.Wait()
	close(errCh)

	// Collect errors
	var errs []error
	for err := range errCh {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return fmt.Errorf("%d ways failed", len(errs))
	}

	return nil
}

// forwardToWay forwards heartbeat to a specific Way.
func (s *Server) forwardToWay(target *protocol.EncryptedWayTarget, epoch uint64) error {
	// For Docker MVP: send directly to way-1 via HTTP
	// In production, this would decrypt target and send via Tor
	url := "http://way-1:9001/heartbeat"

	// Create HeartbeatToWay
	hb := protocol.NewHeartbeatToWay(s.cfg.GateID, "session-token", epoch, "rotation-token")

	// Sign it
	hb.Signature = nil
	msgData, _ := protocol.Marshal(hb)
	hb.Signature = crypto.Sign(msgData, s.privateKey)

	// Compress
	compressed, _ := s.compressor.Compress(hb)

	// Send HTTP POST
	resp, err := http.Post(url, "application/octet-stream", bytes.NewReader(compressed))
	if err != nil {
		return fmt.Errorf("failed to forward to Way: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("Way returned error %d: %s", resp.StatusCode, string(body))
	}

	log.Printf("✓ Heartbeat forwarded to Way successfully")
	return nil
}

// forwardEmergencyCommand forwards emergency command to all Ways.
func (s *Server) forwardEmergencyCommand(cmd *protocol.EmergencyCommand) error {
	s.mu.RLock()
	ways := make([]*WayConnection, 0, len(s.ways))
	for _, way := range s.ways {
		ways = append(ways, way)
	}
	s.mu.RUnlock()

	if len(ways) == 0 {
		log.Println("No Ways to forward emergency command to")
		return nil
	}

	var wg sync.WaitGroup
	for _, way := range ways {
		wg.Add(1)
		go func(w *WayConnection) {
			defer wg.Done()
			// TODO: Send emergency command via Tor
			log.Printf("Would forward emergency command %s to Way %s", cmd.Command, w.ID)
		}(way)
	}

	wg.Wait()
	return nil
}

// createResponse creates a response to send back to The Key.
func (s *Server) createResponse(authenticated bool) *protocol.GateResponse {
	s.mu.RLock()
	defer s.mu.RUnlock()

	resp := protocol.NewGateResponse(authenticated, s.currentEpoch)

	// Add Way status
	for id, way := range s.ways {
		way.mu.RLock()
		status := "unknown"
		if way.Active {
			status = "active"
		} else {
			status = "inactive"
		}
		way.mu.RUnlock()
		resp.WaysStatus[id] = status
	}

	// Sign response
	msgData, _ := protocol.Marshal(resp)
	resp.Signature = crypto.Sign(msgData, s.privateKey)

	return resp
}

// monitorHeartbeat monitors for missed heartbeats.
func (s *Server) monitorHeartbeat(ctx context.Context) {
	defer s.wg.Done()

	ticker := time.NewTicker(time.Duration(s.cfg.Heartbeat.ExpectedIntervalSeconds) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.checkHeartbeat()
		}
	}
}

// checkHeartbeat checks if heartbeat is overdue.
func (s *Server) checkHeartbeat() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.lastHeartbeat.IsZero() {
		// No heartbeat received yet
		return
	}

	elapsed := time.Since(s.lastHeartbeat)
	expectedInterval := time.Duration(s.cfg.Heartbeat.ExpectedIntervalSeconds) * time.Second
	tolerance := time.Duration(s.cfg.Heartbeat.ToleranceSeconds) * time.Second

	if elapsed > expectedInterval+tolerance {
		s.heartbeatMisses++
		log.Printf("Heartbeat missed! (misses: %d/%d, elapsed: %v)",
			s.heartbeatMisses, s.cfg.Heartbeat.MissThreshold, elapsed)

		if s.heartbeatMisses >= int(s.cfg.Heartbeat.MissThreshold) {
			log.Printf("!!! CRITICAL: %d consecutive heartbeats missed !!!", s.heartbeatMisses)
			s.authenticated = false
			// TODO: Trigger alert/notification
		}
	}
}

// GetStatus returns current server status.
func (s *Server) GetStatus() map[string]interface{} {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return map[string]interface{}{
		"gate_id":           s.cfg.GateID,
		"name":              s.cfg.Name,
		"authenticated":     s.authenticated,
		"last_heartbeat":    s.lastHeartbeat,
		"heartbeat_misses":  s.heartbeatMisses,
		"current_rotation":  s.currentRotation,
		"current_epoch":     s.currentEpoch,
		"connected_ways":    len(s.ways),
	}
}

// AddWay adds a Way connection to track.
func (s *Server) AddWay(wayID, onion string, publicKey ed25519.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.ways[wayID] = &WayConnection{
		ID:        wayID,
		Onion:     onion,
		PublicKey: publicKey,
		Active:    false,
	}

	log.Printf("Added Way: %s (%s)", wayID, onion)
}

// RemoveWay removes a Way connection.
func (s *Server) RemoveWay(wayID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.ways, wayID)
	log.Printf("Removed Way: %s", wayID)
}
