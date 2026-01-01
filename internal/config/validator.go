package config

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	onionAddressRegex = regexp.MustCompile(`^[a-z2-7]{16}\.onion$|^[a-z2-7]{56}\.onion$`)
	ed25519PubKeyLen  = 64 // Hex-encoded
	ed25519PrivKeyLen = 128
	aes256KeyLen      = 64 // Hex-encoded
)

// ValidateTheKeyConfig validates The Key configuration.
func ValidateTheKeyConfig(cfg *TheKeyConfig) error {
	if cfg == nil {
		return fmt.Errorf("config is nil")
	}

	// Master key validation
	if cfg.MasterKey.Public == "" {
		return fmt.Errorf("master_key.public is required")
	}
	if cfg.MasterKey.Private == "" {
		return fmt.Errorf("master_key.private is required")
	}
	if len(cfg.MasterKey.Public) != ed25519PubKeyLen {
		return fmt.Errorf("master_key.public must be %d hex characters", ed25519PubKeyLen)
	}
	if len(cfg.MasterKey.Private) != ed25519PrivKeyLen {
		return fmt.Errorf("master_key.private must be %d hex characters", ed25519PrivKeyLen)
	}

	// Tor validation
	if err := validateTorConfig(&cfg.Tor); err != nil {
		return fmt.Errorf("tor config: %w", err)
	}

	// Heartbeat validation
	if cfg.Heartbeat.IntervalSeconds <= 0 {
		return fmt.Errorf("heartbeat.interval_seconds must be positive")
	}
	if cfg.Heartbeat.TimeoutSeconds <= cfg.Heartbeat.IntervalSeconds {
		return fmt.Errorf("heartbeat.timeout_seconds must be greater than interval_seconds")
	}
	if cfg.Heartbeat.RetryAttempts == 0 {
		return fmt.Errorf("heartbeat.retry_attempts must be positive")
	}

	// Rotation validation
	if cfg.Rotation.IntervalSeconds <= 0 {
		return fmt.Errorf("rotation.interval_seconds must be positive")
	}
	if cfg.Rotation.MinGatesPerWay < 1 {
		return fmt.Errorf("rotation.min_gates_per_way must be at least 1")
	}
	if cfg.Rotation.MaxGatesPerWay < cfg.Rotation.MinGatesPerWay {
		return fmt.Errorf("rotation.max_gates_per_way must be >= min_gates_per_way")
	}
	if cfg.Rotation.PreparationTimeSeconds >= cfg.Rotation.IntervalSeconds {
		return fmt.Errorf("rotation.preparation_time_seconds must be less than interval_seconds")
	}

	// Gates validation
	gateIDs := make(map[string]bool)
	for i, gate := range cfg.Gates {
		if err := validateGateConfig(&gate); err != nil {
			return fmt.Errorf("gates[%d]: %w", i, err)
		}
		if gateIDs[gate.ID] {
			return fmt.Errorf("duplicate gate_id: %s", gate.ID)
		}
		gateIDs[gate.ID] = true
	}

	// Ways validation
	wayIDs := make(map[string]bool)
	for i, way := range cfg.Ways {
		if err := validateWayConfig(&way); err != nil {
			return fmt.Errorf("ways[%d]: %w", i, err)
		}
		if wayIDs[way.ID] {
			return fmt.Errorf("duplicate way_id: %s", way.ID)
		}
		wayIDs[way.ID] = true
	}

	// Logging validation
	if err := validateLoggingConfig(&cfg.Logging); err != nil {
		return fmt.Errorf("logging: %w", err)
	}

	// Dashboard validation
	if cfg.Dashboard.Enabled {
		if _, err := net.ResolveTCPAddr("tcp", cfg.Dashboard.Listen); err != nil {
			return fmt.Errorf("dashboard.listen invalid: %w", err)
		}
	}

	return nil
}

// ValidateTheGateConfig validates The Gate configuration.
func ValidateTheGateConfig(cfg *TheGateConfig) error {
	if cfg == nil {
		return fmt.Errorf("config is nil")
	}

	// Gate ID validation
	if cfg.GateID == "" {
		return fmt.Errorf("gate_id is required")
	}
	if _, err := uuid.Parse(cfg.GateID); err != nil {
		return fmt.Errorf("gate_id must be a valid UUID: %w", err)
	}

	// Name validation
	if cfg.Name == "" {
		return fmt.Errorf("name is required")
	}

	// Key pair validation
	if err := validateKeyPairConfig(&cfg.KeyPair); err != nil {
		return fmt.Errorf("key_pair: %w", err)
	}

	// The Key public key validation
	if cfg.TheKeyPublicKey == "" {
		return fmt.Errorf("the_key_public_key is required")
	}
	if len(cfg.TheKeyPublicKey) != ed25519PubKeyLen {
		return fmt.Errorf("the_key_public_key must be %d hex characters", ed25519PubKeyLen)
	}

	// Tor validation
	if err := validateTorConfig(&cfg.Tor); err != nil {
		return fmt.Errorf("tor: %w", err)
	}

	// Server validation
	if cfg.Server.ListenPort <= 0 || cfg.Server.ListenPort > 65535 {
		return fmt.Errorf("server.listen_port must be between 1 and 65535")
	}
	if cfg.Server.MaxConnections <= 0 {
		return fmt.Errorf("server.max_connections must be positive")
	}

	// Heartbeat validation
	if cfg.Heartbeat.ExpectedIntervalSeconds <= 0 {
		return fmt.Errorf("heartbeat.expected_interval_seconds must be positive")
	}
	if cfg.Heartbeat.MissThreshold == 0 {
		return fmt.Errorf("heartbeat.miss_threshold must be positive")
	}

	// Audit validation
	if cfg.Audit.Enabled {
		if cfg.Audit.StoragePath == "" {
			return fmt.Errorf("audit.storage_path is required when enabled")
		}
		if cfg.Audit.RetentionDays == 0 {
			return fmt.Errorf("audit.retention_days must be positive")
		}
	}

	// Monitoring validation
	if cfg.Monitoring.PrometheusEnabled {
		if cfg.Monitoring.PrometheusPort <= 0 || cfg.Monitoring.PrometheusPort > 65535 {
			return fmt.Errorf("monitoring.prometheus_port must be between 1 and 65535")
		}
	}

	// Compression validation
	if cfg.Compression.Enabled {
		if err := validateCompressionConfig(&cfg.Compression); err != nil {
			return fmt.Errorf("compression: %w", err)
		}
	}

	return nil
}

// ValidateTheWayConfig validates The Way configuration.
func ValidateTheWayConfig(cfg *TheWayConfig) error {
	if cfg == nil {
		return fmt.Errorf("config is nil")
	}

	// Way ID validation
	if cfg.WayID == "" {
		return fmt.Errorf("way_id is required")
	}
	if _, err := uuid.Parse(cfg.WayID); err != nil {
		return fmt.Errorf("way_id must be a valid UUID: %w", err)
	}

	// Name validation
	if cfg.Name == "" {
		return fmt.Errorf("name is required")
	}

	// Key pair validation
	if err := validateKeyPairConfig(&cfg.KeyPair); err != nil {
		return fmt.Errorf("key_pair: %w", err)
	}

	// Authorized keys validation
	if cfg.AuthorizedKeys.TheKey == "" {
		return fmt.Errorf("authorized_keys.the_key is required")
	}
	if len(cfg.AuthorizedKeys.TheKey) != ed25519PubKeyLen {
		return fmt.Errorf("authorized_keys.the_key must be %d hex characters", ed25519PubKeyLen)
	}

	// Tor validation
	if err := validateTorConfig(&cfg.Tor); err != nil {
		return fmt.Errorf("tor: %w", err)
	}

	// Server validation
	if cfg.Server.ListenPort <= 0 || cfg.Server.ListenPort > 65535 {
		return fmt.Errorf("server.listen_port must be between 1 and 65535")
	}

	// Heartbeat validation
	if cfg.Heartbeat.TimeoutSeconds <= 0 {
		return fmt.Errorf("heartbeat.timeout_seconds must be positive")
	}
	if cfg.Heartbeat.CheckIntervalSeconds <= 0 {
		return fmt.Errorf("heartbeat.check_interval_seconds must be positive")
	}
	if cfg.Heartbeat.CheckIntervalSeconds >= cfg.Heartbeat.TimeoutSeconds {
		return fmt.Errorf("heartbeat.check_interval_seconds must be less than timeout_seconds")
	}

	// Services validation
	for i, svc := range cfg.Services {
		if err := validateServiceConfig(&svc); err != nil {
			return fmt.Errorf("services[%d]: %w", i, err)
		}
	}

	// Compression validation
	if cfg.Compression.Enabled {
		if err := validateCompressionConfig(&cfg.Compression); err != nil {
			return fmt.Errorf("compression: %w", err)
		}
	}

	return nil
}

// validateGateConfig validates a Gate configuration entry.
func validateGateConfig(cfg *GateConfig) error {
	if cfg.ID == "" {
		return fmt.Errorf("id is required")
	}
	if _, err := uuid.Parse(cfg.ID); err != nil {
		return fmt.Errorf("id must be a valid UUID: %w", err)
	}
	if cfg.Name == "" {
		return fmt.Errorf("name is required")
	}
	if cfg.Onion == "" {
		return fmt.Errorf("onion is required")
	}
	if !onionAddressRegex.MatchString(cfg.Onion) {
		return fmt.Errorf("onion must be a valid .onion address")
	}
	if cfg.PublicKey == "" {
		return fmt.Errorf("public_key is required")
	}
	if len(cfg.PublicKey) != ed25519PubKeyLen {
		return fmt.Errorf("public_key must be %d hex characters", ed25519PubKeyLen)
	}
	return nil
}

// validateWayConfig validates a Way configuration entry.
func validateWayConfig(cfg *WayConfig) error {
	if cfg.ID == "" {
		return fmt.Errorf("id is required")
	}
	if _, err := uuid.Parse(cfg.ID); err != nil {
		return fmt.Errorf("id must be a valid UUID: %w", err)
	}
	if cfg.Name == "" {
		return fmt.Errorf("name is required")
	}
	if cfg.Onion == "" {
		return fmt.Errorf("onion is required")
	}
	if !onionAddressRegex.MatchString(cfg.Onion) {
		return fmt.Errorf("onion must be a valid .onion address")
	}
	if cfg.PublicKey == "" {
		return fmt.Errorf("public_key is required")
	}
	if len(cfg.PublicKey) != ed25519PubKeyLen {
		return fmt.Errorf("public_key must be %d hex characters", ed25519PubKeyLen)
	}
	if len(cfg.Services) == 0 {
		return fmt.Errorf("at least one service is required")
	}
	return nil
}

// validateKeyPairConfig validates a key pair configuration.
func validateKeyPairConfig(cfg *KeyPairConfig) error {
	if cfg.Public == "" {
		return fmt.Errorf("public is required")
	}
	if cfg.Private == "" {
		return fmt.Errorf("private is required")
	}
	if len(cfg.Public) != ed25519PubKeyLen {
		return fmt.Errorf("public must be %d hex characters", ed25519PubKeyLen)
	}
	if len(cfg.Private) != ed25519PrivKeyLen {
		return fmt.Errorf("private must be %d hex characters", ed25519PrivKeyLen)
	}

	// For encryption keys (optional)
	if cfg.EncryptionPublic != "" && len(cfg.EncryptionPublic) != aes256KeyLen {
		return fmt.Errorf("encryption_public must be %d hex characters", aes256KeyLen)
	}
	if cfg.EncryptionPrivate != "" && len(cfg.EncryptionPrivate) != aes256KeyLen {
		return fmt.Errorf("encryption_private must be %d hex characters", aes256KeyLen)
	}

	return nil
}

// validateServiceConfig validates a service configuration.
func validateServiceConfig(cfg *ServiceConfig) error {
	if cfg.Name == "" {
		return fmt.Errorf("name is required")
	}
	if cfg.Type == "" {
		return fmt.Errorf("type is required")
	}

	validTypes := map[string]bool{
		"docker": true,
		"systemd": true,
		"process": true,
	}
	if !validTypes[cfg.Type] {
		return fmt.Errorf("type must be one of: docker, systemd, process")
	}

	if cfg.StartCommand == "" {
		return fmt.Errorf("start_command is required")
	}
	if cfg.StopCommand == "" {
		return fmt.Errorf("stop_command is required")
	}

	return nil
}

// validateTorConfig validates Tor configuration.
func validateTorConfig(cfg *TorConfig) error {
	if cfg.SocksPort <= 0 || cfg.SocksPort > 65535 {
		return fmt.Errorf("socks_port must be between 1 and 65535")
	}
	if cfg.ControlPort <= 0 || cfg.ControlPort > 65535 {
		return fmt.Errorf("control_port must be between 1 and 65535")
	}
	if cfg.DataDirectory == "" {
		return fmt.Errorf("data_directory is required")
	}
	return nil
}

// validateLoggingConfig validates logging configuration.
func validateLoggingConfig(cfg *LoggingConfig) error {
	validLevels := map[string]bool{
		"debug": true,
		"info":  true,
		"warn":  true,
		"error": true,
	}
	if !validLevels[strings.ToLower(cfg.Level)] {
		return fmt.Errorf("level must be one of: debug, info, warn, error")
	}

	validFormats := map[string]bool{
		"json": true,
		"text": true,
	}
	if !validFormats[strings.ToLower(cfg.Format)] {
		return fmt.Errorf("format must be one of: json, text")
	}

	if cfg.Output == "" {
		return fmt.Errorf("output is required")
	}

	return nil
}

// validateCompressionConfig validates compression configuration.
func validateCompressionConfig(cfg *CompressionConfig) error {
	validAlgorithms := map[string]bool{
		"zstd": true,
		"gzip": true,
		"none": true,
	}
	if !validAlgorithms[strings.ToLower(cfg.Algorithm)] {
		return fmt.Errorf("algorithm must be one of: zstd, gzip, none")
	}

	if cfg.Level < 1 || cfg.Level > 22 {
		return fmt.Errorf("level must be between 1 and 22")
	}

	return nil
}

// SanityCheck performs additional sanity checks on The Key configuration.
func SanityCheck(cfg *TheKeyConfig) []string {
	warnings := []string{}

	// Check if rotation interval is reasonable
	rotationDuration := time.Duration(cfg.Rotation.IntervalSeconds) * time.Second
	if rotationDuration < 10*time.Minute {
		warnings = append(warnings, "rotation interval is very short (< 10 minutes)")
	}
	if rotationDuration > 24*time.Hour {
		warnings = append(warnings, "rotation interval is very long (> 24 hours)")
	}

	// Check if heartbeat interval is reasonable
	heartbeatDuration := time.Duration(cfg.Heartbeat.IntervalSeconds) * time.Second
	if heartbeatDuration <= 1*time.Second {
		warnings = append(warnings, "heartbeat interval is very short (<= 1 second)")
	}
	if heartbeatDuration > 1*time.Minute {
		warnings = append(warnings, "heartbeat interval is long (> 1 minute)")
	}

	// Check if timeout is reasonable
	timeoutDuration := time.Duration(cfg.Heartbeat.TimeoutSeconds) * time.Second
	if timeoutDuration < 3*heartbeatDuration {
		warnings = append(warnings, "timeout should be at least 3x heartbeat interval")
	}

	// Check if we have enough gates
	if len(cfg.Gates) < cfg.Rotation.MinGatesPerWay {
		warnings = append(warnings, fmt.Sprintf("not enough gates (%d) for min_gates_per_way (%d)",
			len(cfg.Gates), cfg.Rotation.MinGatesPerWay))
	}

	// Check if we have any ways
	if len(cfg.Ways) == 0 {
		warnings = append(warnings, "no ways configured")
	}

	return warnings
}
