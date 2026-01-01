package config

// DefaultTheKeyConfig returns a default configuration for The Key.
func DefaultTheKeyConfig() *TheKeyConfig {
	return &TheKeyConfig{
		MasterKey: MasterKeyConfig{
			Private: "", // Must be generated
			Public:  "", // Must be generated
		},
		Tor: TorConfig{
			SocksPort:     9050,
			ControlPort:   9051,
			DataDirectory: "/var/lib/tor-the-key",
			UseBridges:    false,
		},
		Heartbeat: HeartbeatConfig{
			IntervalSeconds:   10,
			TimeoutSeconds:    30,
			RetryAttempts:     3,
			RetryDelaySeconds: 2,
		},
		Rotation: RotationConfig{
			IntervalSeconds:        3600, // 1 hour
			PreparationTimeSeconds: 120,  // 2 minutes
			GracePeriodSeconds:     120,  // 2 minutes
			MinGatesPerWay:         2,
			MaxGatesPerWay:         4,
			RandomizeStrategy:      "weighted",
		},
		Gates: []GateConfig{},
		Ways:  []WayConfig{},
		BackupKey: BackupKeyConfig{
			Enabled:                false,
			FailoverTimeoutSeconds: 60,
		},
		Dashboard: DashboardConfig{
			Enabled: true,
			Listen:  "127.0.0.1:3000",
		},
		Logging: LoggingConfig{
			Level:       "info",
			Format:      "json",
			Output:      "/var/log/the-key/app.log",
			AuditLog:    "/var/log/the-key/audit.log",
			EncryptLogs: true,
		},
		Security: SecurityConfig{
			AllowManualRotation:    true,
			Require2FAForEmergency: false,
			EnableTamperDetection:  false,
			AutoDestroyOnPanic:     true,
			EnableMemoryEncryption: true,
		},
	}
}

// DefaultTheGateConfig returns a default configuration for The Gate.
func DefaultTheGateConfig() *TheGateConfig {
	return &TheGateConfig{
		GateID: "", // Must be generated (UUID)
		Name:   "The Gate",
		KeyPair: KeyPairConfig{
			Private:           "", // Must be generated
			Public:            "", // Must be generated
			EncryptionPrivate: "", // Must be generated
			EncryptionPublic:  "", // Must be generated
		},
		TheKeyPublicKey: "", // Must be provided
		Tor: TorConfig{
			SocksPort:     9050,
			ControlPort:   9051,
			DataDirectory: "/var/lib/tor-gate",
			UseBridges:    false,
		},
		Server: ServerConfig{
			ListenPort:            8001,
			MaxConnections:        100,
			RequestTimeoutSeconds: 5,
			RateLimitPerMinute:    600, // 10 heartbeats/sec
		},
		Heartbeat: GateHeartbeatConfig{
			ExpectedIntervalSeconds: 10,
			ToleranceSeconds:        5,
			MissThreshold:           3,
		},
		Rotation: GateRotationConfig{
			AcceptEarlySeconds:     300, // 5 minutes
			TransitionGraceSeconds: 120, // 2 minutes
		},
		Audit: AuditConfig{
			Enabled:       true,
			StoragePath:   "/var/lib/the-gate/audit.db",
			Encrypt:       true,
			RetentionDays: 90,
			MaxSizeMB:     1024,
		},
		Monitoring: MonitoringConfig{
			PrometheusEnabled: true,
			PrometheusPort:    9090,
			HealthCheckPort:   8080,
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
			Output: "/var/log/the-gate/app.log",
		},
		Security: GateSecurityConfig{
			DenyList:                 []string{},
			RequireRotationSignature: true,
			MaxFailedAuthAttempts:    5,
			BanDurationMinutes:       30,
			EnableMemoryEncryption:   true,
		},
		Compression: CompressionConfig{
			Enabled:   true,
			Algorithm: "zstd",
			Level:     3,
		},
	}
}

// DefaultTheWayConfig returns a default configuration for The Way.
func DefaultTheWayConfig() *TheWayConfig {
	return &TheWayConfig{
		WayID: "", // Must be generated (UUID)
		Name:  "The Way",
		KeyPair: KeyPairConfig{
			Private: "", // Must be generated
			Public:  "", // Must be generated
		},
		AuthorizedKeys: AuthorizedKeysConfig{
			TheKey: "", // Must be provided
		},
		Tor: TorConfig{
			SocksPort:     9050,
			ControlPort:   9051,
			DataDirectory: "/var/lib/tor-way",
			UseBridges:    false,
		},
		Server: ServerConfig{
			ListenPort:     9001,
			MaxConnections: 10,
		},
		Heartbeat: WayHeartbeatConfig{
			TimeoutSeconds:       30,
			CheckIntervalSeconds: 5,
		},
		Rotation: WayRotationConfig{
			AcceptEarlySeconds: 180, // 3 minutes
			VerifyAllGates:     true,
		},
		Services: []ServiceConfig{},
		Emergency: EmergencyConfig{
			PanicShutdownDelaySeconds: 0,
			AutoRestartOnRestore:      true,
		},
		Monitoring: MonitoringConfig{
			HealthCheckPort: 9091,
		},
		Logging: LoggingConfig{
			Level:    "info",
			Format:   "json",
			Output:   "/var/log/the-way/app.log",
			AuditLog: "/var/log/the-way/audit.log",
		},
		Security: WaySecurityConfig{
			EnableMemoryEncryption: true,
		},
		Compression: CompressionConfig{
			Enabled:   true,
			Algorithm: "zstd",
			Level:     3,
		},
	}
}
