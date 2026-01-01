package way

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"log"
	"net/http"
	"os/exec"
	"sync"
	"time"

	"github.com/andrinjud/the-key/internal/config"
	"github.com/andrinjud/the-key/internal/crypto"
	"github.com/andrinjud/the-key/internal/protocol"
)

// Controller manages services based on heartbeat status.
type Controller struct {
	cfg              *config.TheWayConfig
	privateKey       ed25519.PrivateKey
	publicKey        ed25519.PublicKey
	theKeyPublicKey  ed25519.PublicKey
	compressor       *protocol.Compressor

	// Heartbeat tracking
	lastHeartbeat    time.Time
	heartbeatTimeout time.Duration
	servicesRunning  bool
	currentEpoch     uint64
	mu               sync.RWMutex

	// Service management
	services         map[string]*ServiceState
	servicesMu       sync.RWMutex

	stopCh           chan struct{}
	wg               sync.WaitGroup
}

// ServiceState tracks the state of a managed service.
type ServiceState struct {
	Config  config.ServiceConfig
	Running bool
	LastCheck time.Time
	mu      sync.RWMutex
}

// NewController creates a new Way controller.
func NewController(cfg *config.TheWayConfig) (*Controller, error) {
	// Parse keys
	privKey, err := crypto.ParsePrivateKeyHex(cfg.KeyPair.Private)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	pubKey, err := crypto.ParsePublicKeyHex(cfg.KeyPair.Public)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	theKeyPubKey, err := crypto.ParsePublicKeyHex(cfg.AuthorizedKeys.TheKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse The Key public key: %w", err)
	}

	// Create compressor
	comp, err := protocol.NewCompressor()
	if err != nil {
		return nil, fmt.Errorf("failed to create compressor: %w", err)
	}

	// Initialize services
	services := make(map[string]*ServiceState)
	for _, svc := range cfg.Services {
		services[svc.Name] = &ServiceState{
			Config:  svc,
			Running: false,
		}
	}

	return &Controller{
		cfg:              cfg,
		privateKey:       privKey,
		publicKey:        pubKey,
		theKeyPublicKey:  theKeyPubKey,
		compressor:       comp,
		heartbeatTimeout: time.Duration(cfg.Heartbeat.TimeoutSeconds) * time.Second,
		services:         services,
		stopCh:           make(chan struct{}),
	}, nil
}

// Start begins the Way controller.
func (c *Controller) Start(ctx context.Context) error {
	log.Printf("Starting Way controller: %s (%s)", c.cfg.Name, c.cfg.WayID)
	log.Printf("Heartbeat timeout: %v", c.heartbeatTimeout)
	log.Printf("Managing %d services", len(c.services))

	// Start heartbeat monitor
	c.wg.Add(1)
	go c.monitorHeartbeat(ctx)

	// Start HTTP server for Docker testing
	mux := http.NewServeMux()
	mux.HandleFunc("/heartbeat", c.handleHeartbeatHTTP)

	httpServer := &http.Server{
		Addr:    fmt.Sprintf(":%d", c.cfg.Server.ListenPort),
		Handler: mux,
	}

	// Start server in background
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		log.Printf("HTTP server listening on port %d", c.cfg.Server.ListenPort)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("HTTP server error: %v", err)
		}
	}()

	log.Println("Way controller started (HTTP mode for Docker testing)")

	<-ctx.Done()

	// Shutdown HTTP server
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	httpServer.Shutdown(shutdownCtx)

	return ctx.Err()
}

// Stop gracefully stops the controller and all services.
func (c *Controller) Stop() {
	log.Println("Stopping Way controller...")
	close(c.stopCh)
	c.wg.Wait()

	// Stop all services
	c.StopAllServices()

	if c.compressor != nil {
		c.compressor.Close()
	}
	log.Println("Way controller stopped")
}

// handleHeartbeatHTTP is the HTTP handler for receiving heartbeats.
func (c *Controller) handleHeartbeatHTTP(w http.ResponseWriter, r *http.Request) {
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
	resp, err := c.HandleHeartbeat(compressedData)
	if err != nil {
		log.Printf("Heartbeat processing error: %v", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Return response
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `{"way_id":"%s","services_running":%t}`, resp.WayId, resp.ServicesRunning)
}

// HandleHeartbeat processes an incoming heartbeat from a Gate.
func (c *Controller) HandleHeartbeat(compressedData []byte) (*protocol.WayResponse, error) {
	// Decompress
	hb := &protocol.HeartbeatToWay{}
	if err := c.compressor.Decompress(compressedData, hb); err != nil {
		return nil, fmt.Errorf("failed to decompress heartbeat: %w", err)
	}

	// TODO: Verify Gate's signature
	// For now, we skip Gate signature verification
	// In production, we would:
	// 1. Marshal message without signature
	// 2. Verify using Gate's public key
	// 3. This requires knowing which Gates are authorized
	_ = hb.Signature // Acknowledge we have it but don't verify yet

	// Verify timestamp
	if !protocol.ValidateTimestamp(hb.Timestamp, 60*time.Second, 10*time.Second) {
		return nil, fmt.Errorf("invalid timestamp: %d", hb.Timestamp)
	}

	// Update heartbeat state
	c.mu.Lock()
	c.lastHeartbeat = time.Now()
	c.currentEpoch = hb.RotationEpoch
	c.mu.Unlock()

	log.Printf("Heartbeat received from gate %s (epoch: %d)", hb.GateId, hb.RotationEpoch)

	// Ensure services are running
	if err := c.StartAllServices(); err != nil {
		log.Printf("Error starting services: %v", err)
	}

	// Create response
	return c.createResponse(), nil
}

// HandleEmergencyCommand processes emergency commands.
func (c *Controller) HandleEmergencyCommand(compressedData []byte) error {
	// Decompress
	cmd := &protocol.EmergencyCommand{}
	if err := c.compressor.Decompress(compressedData, cmd); err != nil {
		return fmt.Errorf("failed to decompress command: %w", err)
	}

	// Verify signature
	signature := cmd.Signature
	cmd.Signature = nil
	msgData, err := protocol.Marshal(cmd)
	if err != nil {
		return fmt.Errorf("failed to marshal for verification: %w", err)
	}

	if !crypto.Verify(msgData, signature, c.theKeyPublicKey) {
		return fmt.Errorf("invalid signature on emergency command")
	}
	cmd.Signature = signature

	log.Printf("!!! Emergency command received: %s !!!", cmd.Command)

	// Handle command
	switch cmd.Command {
	case protocol.EmergencyCommand_PANIC:
		log.Println("PANIC: Shutting down all services immediately")
		return c.StopAllServices()

	case protocol.EmergencyCommand_FREEZE:
		log.Println("FREEZE: Pausing all services")
		return c.StopAllServices()

	case protocol.EmergencyCommand_RESTORE:
		log.Println("RESTORE: Resuming all services")
		return c.StartAllServices()

	default:
		log.Printf("Unknown emergency command: %s", cmd.Command)
	}

	return nil
}

// monitorHeartbeat monitors for heartbeat timeout.
func (c *Controller) monitorHeartbeat(ctx context.Context) {
	defer c.wg.Done()

	checkInterval := time.Duration(c.cfg.Heartbeat.CheckIntervalSeconds) * time.Second
	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-c.stopCh:
			return
		case <-ticker.C:
			c.checkHeartbeatTimeout()
		}
	}
}

// checkHeartbeatTimeout checks if heartbeat has timed out.
func (c *Controller) checkHeartbeatTimeout() {
	c.mu.RLock()
	lastHB := c.lastHeartbeat
	servicesRunning := c.servicesRunning
	c.mu.RUnlock()

	if lastHB.IsZero() {
		// No heartbeat received yet
		if servicesRunning {
			log.Println("No heartbeat received yet, but services are running - stopping them")
			c.StopAllServices()
		}
		return
	}

	elapsed := time.Since(lastHB)
	if elapsed > c.heartbeatTimeout {
		log.Printf("!!! HEARTBEAT TIMEOUT (elapsed: %v, timeout: %v) !!!", elapsed, c.heartbeatTimeout)
		if servicesRunning {
			log.Println("Stopping all services due to heartbeat timeout")
			if err := c.StopAllServices(); err != nil {
				log.Printf("Error stopping services: %v", err)
			}
		}
	}
}

// StartAllServices starts all configured services.
func (c *Controller) StartAllServices() error {
	c.servicesMu.Lock()
	defer c.servicesMu.Unlock()

	var errs []error
	for name, svc := range c.services {
		svc.mu.Lock()
		if !svc.Running {
			log.Printf("Starting service: %s", name)
			if err := c.startService(&svc.Config); err != nil {
				log.Printf("Failed to start %s: %v", name, err)
				errs = append(errs, err)
			} else {
				svc.Running = true
				svc.LastCheck = time.Now()
			}
		}
		svc.mu.Unlock()
	}

	c.mu.Lock()
	c.servicesRunning = true
	c.mu.Unlock()

	if len(errs) > 0 {
		return fmt.Errorf("%d services failed to start", len(errs))
	}
	return nil
}

// StopAllServices stops all configured services.
func (c *Controller) StopAllServices() error {
	c.servicesMu.Lock()
	defer c.servicesMu.Unlock()

	var errs []error
	for name, svc := range c.services {
		svc.mu.Lock()
		if svc.Running {
			log.Printf("Stopping service: %s", name)
			if err := c.stopService(&svc.Config); err != nil {
				log.Printf("Failed to stop %s: %v", name, err)
				errs = append(errs, err)
			} else {
				svc.Running = false
				svc.LastCheck = time.Now()
			}
		}
		svc.mu.Unlock()
	}

	c.mu.Lock()
	c.servicesRunning = false
	c.mu.Unlock()

	if len(errs) > 0 {
		return fmt.Errorf("%d services failed to stop", len(errs))
	}
	return nil
}

// startService starts a single service.
func (c *Controller) startService(svc *config.ServiceConfig) error {
	log.Printf("Executing: %s", svc.StartCommand)
	cmd := exec.Command("sh", "-c", svc.StartCommand)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("start command failed: %w (output: %s)", err, string(output))
	}
	log.Printf("Service %s started: %s", svc.Name, string(output))
	return nil
}

// stopService stops a single service.
func (c *Controller) stopService(svc *config.ServiceConfig) error {
	log.Printf("Executing: %s", svc.StopCommand)
	cmd := exec.Command("sh", "-c", svc.StopCommand)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("stop command failed: %w (output: %s)", err, string(output))
	}
	log.Printf("Service %s stopped: %s", svc.Name, string(output))
	return nil
}

// createResponse creates a response to send back to the Gate.
func (c *Controller) createResponse() *protocol.WayResponse {
	c.mu.RLock()
	lastHB := c.lastHeartbeat
	servicesRunning := c.servicesRunning
	epoch := c.currentEpoch
	c.mu.RUnlock()

	resp := protocol.NewWayResponse(c.cfg.WayID, servicesRunning, lastHB.Unix(), epoch)

	// Sign response
	resp.Signature = nil
	msgData, _ := protocol.Marshal(resp)
	resp.Signature = crypto.Sign(msgData, c.privateKey)

	return resp
}

// GetStatus returns current controller status.
func (c *Controller) GetStatus() map[string]interface{} {
	c.mu.RLock()
	defer c.mu.RUnlock()

	services := make(map[string]bool)
	c.servicesMu.RLock()
	for name, svc := range c.services {
		svc.mu.RLock()
		services[name] = svc.Running
		svc.mu.RUnlock()
	}
	c.servicesMu.RUnlock()

	return map[string]interface{}{
		"way_id":            c.cfg.WayID,
		"name":              c.cfg.Name,
		"last_heartbeat":    c.lastHeartbeat,
		"services_running":  c.servicesRunning,
		"current_epoch":     c.currentEpoch,
		"services":          services,
	}
}
