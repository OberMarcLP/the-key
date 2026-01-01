package config

import (
	"os"
	"path/filepath"
	"testing"
)

// Test data: valid keys (placeholder hex strings of correct length)
var (
	validPublicKey       = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" // 64 chars
	validPrivateKey      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" // 128 chars
	validEncryptionKey   = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210" // 64 chars
	validUUID            = "3f7a9c2e-1b4d-4f8a-9c3e-7d2a1f4b8c9e"
	validOnionV3         = "abcdefg2hijklmnopqr3tuvwxyz45672abcdefg3hijklmnopqr4tuvw.onion" // 56 chars before .onion (base32: a-z, 2-7)
)

func TestLoadAndSaveTheKeyConfig(t *testing.T) {
	cfg := DefaultTheKeyConfig()
	cfg.MasterKey.Public = validPublicKey
	cfg.MasterKey.Private = validPrivateKey

	// Create temp file
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "the-key.yaml")

	// Save
	if err := SaveTheKeyConfig(cfg, path); err != nil {
		t.Fatalf("Failed to save config: %v", err)
	}

	// Verify file exists
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Fatalf("Config file was not created")
	}

	// Load
	loaded, err := LoadTheKeyConfig(path)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}

	// Verify
	if loaded.MasterKey.Public != cfg.MasterKey.Public {
		t.Errorf("Public key mismatch")
	}
	if loaded.Heartbeat.IntervalSeconds != cfg.Heartbeat.IntervalSeconds {
		t.Errorf("Heartbeat interval mismatch")
	}
}

func TestLoadAndSaveTheGateConfig(t *testing.T) {
	cfg := DefaultTheGateConfig()
	cfg.GateID = validUUID
	cfg.KeyPair.Public = validPublicKey
	cfg.KeyPair.Private = validPrivateKey
	cfg.KeyPair.EncryptionPublic = validEncryptionKey
	cfg.KeyPair.EncryptionPrivate = validEncryptionKey
	cfg.TheKeyPublicKey = validPublicKey

	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "the-gate.yaml")

	if err := SaveTheGateConfig(cfg, path); err != nil {
		t.Fatalf("Failed to save: %v", err)
	}

	loaded, err := LoadTheGateConfig(path)
	if err != nil {
		t.Fatalf("Failed to load: %v", err)
	}

	if loaded.GateID != cfg.GateID {
		t.Errorf("GateID mismatch")
	}
	if loaded.Server.ListenPort != cfg.Server.ListenPort {
		t.Errorf("Port mismatch")
	}
}

func TestLoadAndSaveTheWayConfig(t *testing.T) {
	cfg := DefaultTheWayConfig()
	cfg.WayID = validUUID
	cfg.KeyPair.Public = validPublicKey
	cfg.KeyPair.Private = validPrivateKey
	cfg.AuthorizedKeys.TheKey = validPublicKey

	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "the-way.yaml")

	if err := SaveTheWayConfig(cfg, path); err != nil {
		t.Fatalf("Failed to save: %v", err)
	}

	loaded, err := LoadTheWayConfig(path)
	if err != nil {
		t.Fatalf("Failed to load: %v", err)
	}

	if loaded.WayID != cfg.WayID {
		t.Errorf("WayID mismatch")
	}
	if loaded.Server.ListenPort != cfg.Server.ListenPort {
		t.Errorf("Port mismatch")
	}
}

func TestLoadNonexistentFile(t *testing.T) {
	_, err := LoadTheKeyConfig("/nonexistent/path.yaml")
	if err == nil {
		t.Errorf("Should fail to load nonexistent file")
	}
}

func TestSaveToInvalidPath(t *testing.T) {
	cfg := DefaultTheKeyConfig()
	err := SaveTheKeyConfig(cfg, "/invalid/path/that/does/not/exist/config.yaml")
	if err == nil {
		t.Errorf("Should fail to save to invalid path")
	}
}

func TestValidateTheKeyConfig(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(*TheKeyConfig)
		wantErr bool
		errMsg  string
	}{
		{
			name: "Valid config",
			modify: func(cfg *TheKeyConfig) {
				cfg.MasterKey.Public = validPublicKey
				cfg.MasterKey.Private = validPrivateKey
			},
			wantErr: false,
		},
		{
			name: "Missing master public key",
			modify: func(cfg *TheKeyConfig) {
				cfg.MasterKey.Public = ""
				cfg.MasterKey.Private = validPrivateKey
			},
			wantErr: true,
			errMsg:  "master_key.public is required",
		},
		{
			name: "Missing master private key",
			modify: func(cfg *TheKeyConfig) {
				cfg.MasterKey.Public = validPublicKey
				cfg.MasterKey.Private = ""
			},
			wantErr: true,
			errMsg:  "master_key.private is required",
		},
		{
			name: "Invalid heartbeat interval",
			modify: func(cfg *TheKeyConfig) {
				cfg.MasterKey.Public = validPublicKey
				cfg.MasterKey.Private = validPrivateKey
				cfg.Heartbeat.IntervalSeconds = 0
			},
			wantErr: true,
			errMsg:  "heartbeat.interval_seconds must be positive",
		},
		{
			name: "Timeout less than interval",
			modify: func(cfg *TheKeyConfig) {
				cfg.MasterKey.Public = validPublicKey
				cfg.MasterKey.Private = validPrivateKey
				cfg.Heartbeat.IntervalSeconds = 30
				cfg.Heartbeat.TimeoutSeconds = 20
			},
			wantErr: true,
			errMsg:  "heartbeat.timeout_seconds must be greater than interval_seconds",
		},
		{
			name: "Invalid rotation config",
			modify: func(cfg *TheKeyConfig) {
				cfg.MasterKey.Public = validPublicKey
				cfg.MasterKey.Private = validPrivateKey
				cfg.Rotation.MinGatesPerWay = 5
				cfg.Rotation.MaxGatesPerWay = 2
			},
			wantErr: true,
			errMsg:  "rotation.max_gates_per_way must be >= min_gates_per_way",
		},
		{
			name: "Invalid Tor port",
			modify: func(cfg *TheKeyConfig) {
				cfg.MasterKey.Public = validPublicKey
				cfg.MasterKey.Private = validPrivateKey
				cfg.Tor.SocksPort = 0
			},
			wantErr: true,
			errMsg:  "socks_port must be between 1 and 65535",
		},
		{
			name: "Invalid logging level",
			modify: func(cfg *TheKeyConfig) {
				cfg.MasterKey.Public = validPublicKey
				cfg.MasterKey.Private = validPrivateKey
				cfg.Logging.Level = "invalid"
			},
			wantErr: true,
			errMsg:  "level must be one of: debug, info, warn, error",
		},
		{
			name: "Invalid dashboard listen address",
			modify: func(cfg *TheKeyConfig) {
				cfg.MasterKey.Public = validPublicKey
				cfg.MasterKey.Private = validPrivateKey
				cfg.Dashboard.Enabled = true
				cfg.Dashboard.Listen = "invalid:address:port"
			},
			wantErr: true,
			errMsg:  "dashboard.listen invalid",
		},
		{
			name: "Duplicate gate IDs",
			modify: func(cfg *TheKeyConfig) {
				cfg.MasterKey.Public = validPublicKey
				cfg.MasterKey.Private = validPrivateKey
				cfg.Gates = []GateConfig{
					{
						ID:        validUUID,
						Name:      "Gate 1",
						Onion:     validOnionV3,
						PublicKey: validPublicKey,
					},
					{
						ID:        validUUID, // Same ID
						Name:      "Gate 2",
						Onion:     validOnionV3,
						PublicKey: validPublicKey,
					},
				}
			},
			wantErr: true,
			errMsg:  "duplicate gate_id",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultTheKeyConfig()
			tt.modify(cfg)

			err := ValidateTheKeyConfig(cfg)
			if tt.wantErr && err == nil {
				t.Errorf("Expected error but got none")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
			if tt.wantErr && err != nil && tt.errMsg != "" {
				if !contains(err.Error(), tt.errMsg) {
					t.Errorf("Error message '%s' does not contain '%s'", err.Error(), tt.errMsg)
				}
			}
		})
	}
}

func TestValidateTheGateConfig(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(*TheGateConfig)
		wantErr bool
		errMsg  string
	}{
		{
			name: "Valid config",
			modify: func(cfg *TheGateConfig) {
				cfg.GateID = validUUID
				cfg.KeyPair.Public = validPublicKey
				cfg.KeyPair.Private = validPrivateKey
				cfg.KeyPair.EncryptionPublic = validEncryptionKey
				cfg.KeyPair.EncryptionPrivate = validEncryptionKey
				cfg.TheKeyPublicKey = validPublicKey
			},
			wantErr: false,
		},
		{
			name: "Missing gate ID",
			modify: func(cfg *TheGateConfig) {
				cfg.GateID = ""
				cfg.KeyPair.Public = validPublicKey
				cfg.KeyPair.Private = validPrivateKey
				cfg.TheKeyPublicKey = validPublicKey
			},
			wantErr: true,
			errMsg:  "gate_id is required",
		},
		{
			name: "Invalid gate ID format",
			modify: func(cfg *TheGateConfig) {
				cfg.GateID = "not-a-uuid"
				cfg.KeyPair.Public = validPublicKey
				cfg.KeyPair.Private = validPrivateKey
				cfg.TheKeyPublicKey = validPublicKey
			},
			wantErr: true,
			errMsg:  "gate_id must be a valid UUID",
		},
		{
			name: "Missing name",
			modify: func(cfg *TheGateConfig) {
				cfg.GateID = validUUID
				cfg.Name = ""
				cfg.KeyPair.Public = validPublicKey
				cfg.KeyPair.Private = validPrivateKey
				cfg.TheKeyPublicKey = validPublicKey
			},
			wantErr: true,
			errMsg:  "name is required",
		},
		{
			name: "Invalid port",
			modify: func(cfg *TheGateConfig) {
				cfg.GateID = validUUID
				cfg.KeyPair.Public = validPublicKey
				cfg.KeyPair.Private = validPrivateKey
				cfg.TheKeyPublicKey = validPublicKey
				cfg.Server.ListenPort = 99999
			},
			wantErr: true,
			errMsg:  "server.listen_port must be between 1 and 65535",
		},
		{
			name: "Invalid The Key public key",
			modify: func(cfg *TheGateConfig) {
				cfg.GateID = validUUID
				cfg.KeyPair.Public = validPublicKey
				cfg.KeyPair.Private = validPrivateKey
				cfg.TheKeyPublicKey = "short"
			},
			wantErr: true,
			errMsg:  "the_key_public_key must be 64 hex characters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultTheGateConfig()
			tt.modify(cfg)

			err := ValidateTheGateConfig(cfg)
			if tt.wantErr && err == nil {
				t.Errorf("Expected error but got none")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
			if tt.wantErr && err != nil && tt.errMsg != "" {
				if !contains(err.Error(), tt.errMsg) {
					t.Errorf("Error message '%s' does not contain '%s'", err.Error(), tt.errMsg)
				}
			}
		})
	}
}

func TestValidateTheWayConfig(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(*TheWayConfig)
		wantErr bool
		errMsg  string
	}{
		{
			name: "Valid config",
			modify: func(cfg *TheWayConfig) {
				cfg.WayID = validUUID
				cfg.KeyPair.Public = validPublicKey
				cfg.KeyPair.Private = validPrivateKey
				cfg.AuthorizedKeys.TheKey = validPublicKey
			},
			wantErr: false,
		},
		{
			name: "Missing way ID",
			modify: func(cfg *TheWayConfig) {
				cfg.WayID = ""
				cfg.KeyPair.Public = validPublicKey
				cfg.KeyPair.Private = validPrivateKey
				cfg.AuthorizedKeys.TheKey = validPublicKey
			},
			wantErr: true,
			errMsg:  "way_id is required",
		},
		{
			name: "Invalid way ID format",
			modify: func(cfg *TheWayConfig) {
				cfg.WayID = "not-a-uuid"
				cfg.KeyPair.Public = validPublicKey
				cfg.KeyPair.Private = validPrivateKey
				cfg.AuthorizedKeys.TheKey = validPublicKey
			},
			wantErr: true,
			errMsg:  "way_id must be a valid UUID",
		},
		{
			name: "Missing authorized key",
			modify: func(cfg *TheWayConfig) {
				cfg.WayID = validUUID
				cfg.KeyPair.Public = validPublicKey
				cfg.KeyPair.Private = validPrivateKey
				cfg.AuthorizedKeys.TheKey = ""
			},
			wantErr: true,
			errMsg:  "authorized_keys.the_key is required",
		},
		{
			name: "Invalid heartbeat config",
			modify: func(cfg *TheWayConfig) {
				cfg.WayID = validUUID
				cfg.KeyPair.Public = validPublicKey
				cfg.KeyPair.Private = validPrivateKey
				cfg.AuthorizedKeys.TheKey = validPublicKey
				cfg.Heartbeat.TimeoutSeconds = 10
				cfg.Heartbeat.CheckIntervalSeconds = 15
			},
			wantErr: true,
			errMsg:  "heartbeat.check_interval_seconds must be less than timeout_seconds",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultTheWayConfig()
			tt.modify(cfg)

			err := ValidateTheWayConfig(cfg)
			if tt.wantErr && err == nil {
				t.Errorf("Expected error but got none")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
			if tt.wantErr && err != nil && tt.errMsg != "" {
				if !contains(err.Error(), tt.errMsg) {
					t.Errorf("Error message '%s' does not contain '%s'", err.Error(), tt.errMsg)
				}
			}
		})
	}
}

func TestValidateGateConfig(t *testing.T) {
	tests := []struct {
		name    string
		gate    GateConfig
		wantErr bool
	}{
		{
			name: "Valid gate",
			gate: GateConfig{
				ID:        validUUID,
				Name:      "Test Gate",
				Onion:     validOnionV3,
				PublicKey: validPublicKey,
			},
			wantErr: false,
		},
		{
			name: "Valid v2 onion",
			gate: GateConfig{
				ID:        validUUID,
				Name:      "Test Gate",
				Onion:     "abcdefghijklmnop.onion", // 16 chars
				PublicKey: validPublicKey,
			},
			wantErr: false,
		},
		{
			name: "Invalid onion address",
			gate: GateConfig{
				ID:        validUUID,
				Name:      "Test Gate",
				Onion:     "invalid.onion",
				PublicKey: validPublicKey,
			},
			wantErr: true,
		},
		{
			name: "Missing ID",
			gate: GateConfig{
				ID:        "",
				Name:      "Test Gate",
				Onion:     validOnionV3,
				PublicKey: validPublicKey,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateGateConfig(&tt.gate)
			if tt.wantErr && err == nil {
				t.Errorf("Expected error but got none")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

func TestValidateServiceConfig(t *testing.T) {
	tests := []struct {
		name    string
		service ServiceConfig
		wantErr bool
	}{
		{
			name: "Valid docker service",
			service: ServiceConfig{
				Name:         "web",
				Type:         "docker",
				StartCommand: "docker start web",
				StopCommand:  "docker stop web",
			},
			wantErr: false,
		},
		{
			name: "Valid systemd service",
			service: ServiceConfig{
				Name:         "nginx",
				Type:         "systemd",
				StartCommand: "systemctl start nginx",
				StopCommand:  "systemctl stop nginx",
			},
			wantErr: false,
		},
		{
			name: "Invalid service type",
			service: ServiceConfig{
				Name:         "web",
				Type:         "invalid",
				StartCommand: "start",
				StopCommand:  "stop",
			},
			wantErr: true,
		},
		{
			name: "Missing start command",
			service: ServiceConfig{
				Name:        "web",
				Type:        "docker",
				StopCommand: "docker stop web",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateServiceConfig(&tt.service)
			if tt.wantErr && err == nil {
				t.Errorf("Expected error but got none")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

func TestValidateCompressionConfig(t *testing.T) {
	tests := []struct {
		name    string
		comp    CompressionConfig
		wantErr bool
	}{
		{
			name: "Valid zstd",
			comp: CompressionConfig{
				Enabled:   true,
				Algorithm: "zstd",
				Level:     3,
			},
			wantErr: false,
		},
		{
			name: "Valid gzip",
			comp: CompressionConfig{
				Enabled:   true,
				Algorithm: "gzip",
				Level:     6,
			},
			wantErr: false,
		},
		{
			name: "Invalid algorithm",
			comp: CompressionConfig{
				Enabled:   true,
				Algorithm: "invalid",
				Level:     3,
			},
			wantErr: true,
		},
		{
			name: "Invalid level too high",
			comp: CompressionConfig{
				Enabled:   true,
				Algorithm: "zstd",
				Level:     99,
			},
			wantErr: true,
		},
		{
			name: "Invalid level too low",
			comp: CompressionConfig{
				Enabled:   true,
				Algorithm: "zstd",
				Level:     0,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateCompressionConfig(&tt.comp)
			if tt.wantErr && err == nil {
				t.Errorf("Expected error but got none")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

func TestSanityCheck(t *testing.T) {
	cfg := DefaultTheKeyConfig()
	cfg.MasterKey.Public = validPublicKey
	cfg.MasterKey.Private = validPrivateKey

	// Default config should have minimal warnings
	warnings := SanityCheck(cfg)
	t.Logf("Default config warnings: %d", len(warnings))
	for _, w := range warnings {
		t.Logf("  - %s", w)
	}

	// Test very short rotation
	cfg.Rotation.IntervalSeconds = 60 // 1 minute
	warnings = SanityCheck(cfg)
	if !containsWarning(warnings, "rotation interval is very short") {
		t.Errorf("Should warn about short rotation interval")
	}

	// Test very long rotation
	cfg.Rotation.IntervalSeconds = 86400 * 2 // 2 days
	warnings = SanityCheck(cfg)
	if !containsWarning(warnings, "rotation interval is very long") {
		t.Errorf("Should warn about long rotation interval")
	}

	// Test short heartbeat
	cfg.Rotation.IntervalSeconds = 3600 // Reset
	cfg.Heartbeat.IntervalSeconds = 1 // Less than 1 second would require float
	warnings = SanityCheck(cfg)
	if !containsWarning(warnings, "heartbeat interval is very short") {
		t.Errorf("Should warn about short heartbeat interval")
	}

	// Test not enough gates
	cfg.Heartbeat.IntervalSeconds = 10 // Reset
	cfg.Rotation.MinGatesPerWay = 5
	cfg.Gates = []GateConfig{
		{ID: validUUID, Name: "Gate 1", Onion: validOnionV3, PublicKey: validPublicKey},
	}
	warnings = SanityCheck(cfg)
	if !containsWarning(warnings, "not enough gates") {
		t.Errorf("Should warn about insufficient gates")
	}

	// Test no ways
	cfg.Ways = []WayConfig{}
	warnings = SanityCheck(cfg)
	if !containsWarning(warnings, "no ways configured") {
		t.Errorf("Should warn about no ways")
	}
}

func TestDefaultConfigs(t *testing.T) {
	// Test default configs can be validated after setting required fields
	t.Run("TheKey default", func(t *testing.T) {
		cfg := DefaultTheKeyConfig()
		cfg.MasterKey.Public = validPublicKey
		cfg.MasterKey.Private = validPrivateKey

		if err := ValidateTheKeyConfig(cfg); err != nil {
			t.Errorf("Default TheKey config should be valid: %v", err)
		}
	})

	t.Run("TheGate default", func(t *testing.T) {
		cfg := DefaultTheGateConfig()
		cfg.GateID = validUUID
		cfg.KeyPair.Public = validPublicKey
		cfg.KeyPair.Private = validPrivateKey
		cfg.KeyPair.EncryptionPublic = validEncryptionKey
		cfg.KeyPair.EncryptionPrivate = validEncryptionKey
		cfg.TheKeyPublicKey = validPublicKey

		if err := ValidateTheGateConfig(cfg); err != nil {
			t.Errorf("Default TheGate config should be valid: %v", err)
		}
	})

	t.Run("TheWay default", func(t *testing.T) {
		cfg := DefaultTheWayConfig()
		cfg.WayID = validUUID
		cfg.KeyPair.Public = validPublicKey
		cfg.KeyPair.Private = validPrivateKey
		cfg.AuthorizedKeys.TheKey = validPublicKey

		if err := ValidateTheWayConfig(cfg); err != nil {
			t.Errorf("Default TheWay config should be valid: %v", err)
		}
	})
}

// Helper function
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > len(substr) && containsSubstring(s, substr))
}

func containsSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func containsWarning(warnings []string, substr string) bool {
	for _, w := range warnings {
		if contains(w, substr) {
			return true
		}
	}
	return false
}
