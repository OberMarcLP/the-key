// Package config provides configuration loading and validation for The Key system.
package config

import (
	"time"
)

// TheKeyConfig is the configuration for The Key application.
type TheKeyConfig struct {
	MasterKey MasterKeyConfig `yaml:"master_key"`
	Tor       TorConfig       `yaml:"tor"`
	Heartbeat HeartbeatConfig `yaml:"heartbeat"`
	Rotation  RotationConfig  `yaml:"rotation"`
	Gates     []GateConfig    `yaml:"gates"`
	Ways      []WayConfig     `yaml:"ways"`
	BackupKey BackupKeyConfig `yaml:"backup_key"`
	Dashboard DashboardConfig `yaml:"dashboard"`
	Logging   LoggingConfig   `yaml:"logging"`
	Security  SecurityConfig  `yaml:"security"`
}

// MasterKeyConfig holds the master Ed25519 key pair.
type MasterKeyConfig struct {
	Private string `yaml:"private"` // Base64-encoded private key
	Public  string `yaml:"public"`  // Base64-encoded public key
}

// TorConfig configures Tor connectivity.
type TorConfig struct {
	SocksPort     int    `yaml:"socks_port"`
	ControlPort   int    `yaml:"control_port"`
	DataDirectory string `yaml:"data_directory"`
	UseBridges    bool   `yaml:"use_bridges"`
}

// HeartbeatConfig configures heartbeat timing.
type HeartbeatConfig struct {
	IntervalSeconds    int `yaml:"interval_seconds"`
	TimeoutSeconds     int `yaml:"timeout_seconds"`
	RetryAttempts      int `yaml:"retry_attempts"`
	RetryDelaySeconds  int `yaml:"retry_delay_seconds"`
}

// RotationConfig configures Gate-to-Way rotation.
type RotationConfig struct {
	IntervalSeconds           int    `yaml:"interval_seconds"`
	PreparationTimeSeconds    int    `yaml:"preparation_time_seconds"`
	GracePeriodSeconds        int    `yaml:"grace_period_seconds"`
	MinGatesPerWay            int    `yaml:"min_gates_per_way"`
	MaxGatesPerWay            int    `yaml:"max_gates_per_way"`
	RandomizeStrategy         string `yaml:"randomize_strategy"`
}

// GateConfig defines a single Gate.
type GateConfig struct {
	ID            string `yaml:"id"`             // UUID v4
	Name          string `yaml:"name"`
	Onion         string `yaml:"onion"`          // .onion:port
	PublicKey     string `yaml:"public_key"`     // Ed25519 public key
	EncryptionKey string `yaml:"encryption_key"` // X25519 key for encrypting assignments
	Fingerprint   string `yaml:"fingerprint"`    // SHA256 fingerprint for pinning
	Priority      int    `yaml:"priority"`       // Higher = more likely to be assigned
}

// WayConfig defines a single Way.
type WayConfig struct {
	ID          string          `yaml:"id"`          // UUID v4
	Name        string          `yaml:"name"`
	Onion       string          `yaml:"onion"`       // .onion:port
	PublicKey   string          `yaml:"public_key"`  // Ed25519 public key
	Fingerprint string          `yaml:"fingerprint"` // SHA256 fingerprint
	Services    []ServiceConfig `yaml:"services"`
	Critical    bool            `yaml:"critical"` // If true, gets max redundancy
}

// ServiceConfig defines a service to control.
type ServiceConfig struct {
	Name          string `yaml:"name"`
	Type          string `yaml:"type"`           // "systemd" or "docker"
	StartCommand  string `yaml:"start_command"`
	StopCommand   string `yaml:"stop_command"`
	StatusCommand string `yaml:"status_command"`
}

// BackupKeyConfig configures the backup Key device.
type BackupKeyConfig struct {
	Enabled               bool   `yaml:"enabled"`
	Onion                 string `yaml:"onion"`
	PublicKey             string `yaml:"public_key"`
	FailoverTimeoutSeconds int   `yaml:"failover_timeout_seconds"`
}

// DashboardConfig configures the web dashboard.
type DashboardConfig struct {
	Enabled   bool   `yaml:"enabled"`
	Listen    string `yaml:"listen"`
	TLSCert   string `yaml:"tls_cert"`
	TLSKey    string `yaml:"tls_key"`
	AuthToken string `yaml:"auth_token"`
}

// LoggingConfig configures logging.
type LoggingConfig struct {
	Level       string `yaml:"level"`        // debug|info|warn|error
	Format      string `yaml:"format"`       // json|text
	Output      string `yaml:"output"`       // File path
	AuditLog    string `yaml:"audit_log"`    // Audit log path
	EncryptLogs bool   `yaml:"encrypt_logs"`
}

// SecurityConfig holds security settings.
type SecurityConfig struct {
	AllowManualRotation    bool `yaml:"allow_manual_rotation"`
	Require2FAForEmergency bool `yaml:"require_2fa_for_emergency"`
	EnableTamperDetection  bool `yaml:"enable_tamper_detection"`
	AutoDestroyOnPanic     bool `yaml:"auto_destroy_on_panic"`
	EnableMemoryEncryption bool `yaml:"enable_memory_encryption"`
}

// TheGateConfig is the configuration for The Gate server.
type TheGateConfig struct {
	GateID         string               `yaml:"gate_id"` // UUID v4
	Name           string               `yaml:"name"`
	KeyPair        KeyPairConfig        `yaml:"keypair"`
	TheKeyPublicKey string              `yaml:"the_key_public_key"`
	Tor            TorConfig            `yaml:"tor"`
	Server         ServerConfig         `yaml:"server"`
	Heartbeat      GateHeartbeatConfig  `yaml:"heartbeat"`
	Rotation       GateRotationConfig   `yaml:"rotation"`
	Audit          AuditConfig          `yaml:"audit"`
	Monitoring     MonitoringConfig     `yaml:"monitoring"`
	Logging        LoggingConfig        `yaml:"logging"`
	Security       GateSecurityConfig   `yaml:"security"`
	Compression    CompressionConfig    `yaml:"compression"`
}

// KeyPairConfig holds a key pair.
type KeyPairConfig struct {
	Private           string `yaml:"private"`
	Public            string `yaml:"public"`
	EncryptionPrivate string `yaml:"encryption_private"`
	EncryptionPublic  string `yaml:"encryption_public"`
}

// ServerConfig configures the server.
type ServerConfig struct {
	ListenPort           int `yaml:"listen_port"`
	MaxConnections       int `yaml:"max_connections"`
	RequestTimeoutSeconds int `yaml:"request_timeout_seconds"`
	RateLimitPerMinute   int `yaml:"rate_limit_per_minute"`
}

// GateHeartbeatConfig for Gate heartbeat settings.
type GateHeartbeatConfig struct {
	ExpectedIntervalSeconds int `yaml:"expected_interval_seconds"`
	ToleranceSeconds        int `yaml:"tolerance_seconds"`
	MissThreshold           int `yaml:"miss_threshold"`
}

// GateRotationConfig for Gate rotation settings.
type GateRotationConfig struct {
	AcceptEarlySeconds      int `yaml:"accept_early_seconds"`
	TransitionGraceSeconds  int `yaml:"transition_grace_seconds"`
}

// AuditConfig configures audit logging.
type AuditConfig struct {
	Enabled       bool   `yaml:"enabled"`
	StoragePath   string `yaml:"storage_path"`
	Encrypt       bool   `yaml:"encrypt"`
	RetentionDays int    `yaml:"retention_days"`
	MaxSizeMB     int    `yaml:"max_size_mb"`
}

// MonitoringConfig configures monitoring.
type MonitoringConfig struct {
	PrometheusEnabled bool `yaml:"prometheus_enabled"`
	PrometheusPort    int  `yaml:"prometheus_port"`
	HealthCheckPort   int  `yaml:"health_check_port"`
}

// GateSecurityConfig for Gate security settings.
type GateSecurityConfig struct {
	DenyList                []string `yaml:"deny_list"`
	RequireRotationSignature bool    `yaml:"require_rotation_signature"`
	MaxFailedAuthAttempts    int     `yaml:"max_failed_auth_attempts"`
	BanDurationMinutes       int     `yaml:"ban_duration_minutes"`
	EnableMemoryEncryption   bool    `yaml:"enable_memory_encryption"`
}

// CompressionConfig configures compression.
type CompressionConfig struct {
	Enabled   bool   `yaml:"enabled"`
	Algorithm string `yaml:"algorithm"` // "zstd"
	Level     int    `yaml:"level"`     // 1-22 for zstd
}

// TheWayConfig is the configuration for The Way controller.
type TheWayConfig struct {
	WayID          string              `yaml:"way_id"` // UUID v4
	Name           string              `yaml:"name"`
	KeyPair        KeyPairConfig       `yaml:"keypair"`
	AuthorizedKeys AuthorizedKeysConfig `yaml:"authorized_keys"`
	Tor            TorConfig           `yaml:"tor"`
	Server         ServerConfig        `yaml:"server"`
	Heartbeat      WayHeartbeatConfig  `yaml:"heartbeat"`
	Rotation       WayRotationConfig   `yaml:"rotation"`
	Services       []ServiceConfig     `yaml:"services"`
	Emergency      EmergencyConfig     `yaml:"emergency"`
	Monitoring     MonitoringConfig    `yaml:"monitoring"`
	Logging        LoggingConfig       `yaml:"logging"`
	Security       WaySecurityConfig   `yaml:"security"`
	Compression    CompressionConfig   `yaml:"compression"`
}

// AuthorizedKeysConfig holds authorized public keys.
type AuthorizedKeysConfig struct {
	TheKey string `yaml:"the_key"` // The Key's master public key
}

// WayHeartbeatConfig for Way heartbeat settings.
type WayHeartbeatConfig struct {
	TimeoutSeconds      int `yaml:"timeout_seconds"`
	CheckIntervalSeconds int `yaml:"check_interval_seconds"`
}

// WayRotationConfig for Way rotation settings.
type WayRotationConfig struct {
	AcceptEarlySeconds int  `yaml:"accept_early_seconds"`
	VerifyAllGates     bool `yaml:"verify_all_gates"`
}

// EmergencyConfig configures emergency behavior.
type EmergencyConfig struct {
	PanicShutdownDelaySeconds int  `yaml:"panic_shutdown_delay_seconds"`
	AutoRestartOnRestore      bool `yaml:"auto_restart_on_restore"`
}

// WaySecurityConfig for Way security settings.
type WaySecurityConfig struct {
	EnableMemoryEncryption bool `yaml:"enable_memory_encryption"`
}

// Helper methods

// HeartbeatInterval returns the heartbeat interval as time.Duration.
func (c *HeartbeatConfig) Interval() time.Duration {
	return time.Duration(c.IntervalSeconds) * time.Second
}

// Timeout returns the heartbeat timeout as time.Duration.
func (c *HeartbeatConfig) Timeout() time.Duration {
	return time.Duration(c.TimeoutSeconds) * time.Second
}

// RetryDelay returns the retry delay as time.Duration.
func (c *HeartbeatConfig) RetryDelay() time.Duration {
	return time.Duration(c.RetryDelaySeconds) * time.Second
}

// Interval returns the rotation interval as time.Duration.
func (c *RotationConfig) Interval() time.Duration {
	return time.Duration(c.IntervalSeconds) * time.Second
}

// PreparationTime returns the preparation time as time.Duration.
func (c *RotationConfig) PreparationTime() time.Duration {
	return time.Duration(c.PreparationTimeSeconds) * time.Second
}

// GracePeriod returns the grace period as time.Duration.
func (c *RotationConfig) GracePeriod() time.Duration {
	return time.Duration(c.GracePeriodSeconds) * time.Second
}
