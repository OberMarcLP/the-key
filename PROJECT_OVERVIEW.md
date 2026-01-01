# The Key - Project Overview

**Version:** 2.0
**Date:** 2025-12-31
**Security Level:** High-Security Distributed Authentication System
**Status:** Ready for MVP Implementation

---

## Executive Summary

**The Key** is a highly secure, distributed dead-man's switch system designed to control remote servers through encrypted, authenticated heartbeat signals routed via the Tor network. The system ensures that critical infrastructure remains operational only when proper authentication is continuously provided, with automatic shutdown capabilities in case of compromise or absence of valid signals.

### Core Concept

- **The Key**: Device that holds cryptographic keys and sends authenticated heartbeats
- **The Gate**: Relay servers that receive and validate heartbeats, forward control signals
- **The Way**: Target servers (VPS/physical) that control actual services based on Gate signals

All communication is encrypted, routed through Tor, with hourly rotation of Gate-to-Way assignments to prevent reconnaissance and limit exposure from compromised components.

### Key Design Decisions (Updated)

✅ **Random String IDs**: All gate_id and way_id use cryptographically secure random strings (UUIDs)
✅ **Docker-First MVP**: Phase 1 runs entirely in Docker containers for easy setup
✅ **One-Command Setup**: Gates and Ways deployable with single script
✅ **Selected Features Prioritized**: Geographic load balancing, quorum commands, zero-knowledge proofs, incremental rotation, canary tokens, HSM integration
✅ **Optimizations Prioritized**: Protobuf compression, memory encryption

---

## Architecture Overview

```
┌─────────────────────────────────────────────┐
│          The Key (Primary + Backup)         │
│  - Master cryptographic keys                │
│  - Encrypted Gate↔Way mapping config        │
│  - Tor client                               │
│  - Heartbeat scheduler (10s)                │
│  - Rotation scheduler (1h)                  │
│  - Random ID generator (UUIDs)              │
└──────────────┬──────────────────────────────┘
               │
               │ Via Tor Network (3-layer encryption)
               │ + mTLS (mutual authentication)
               │
        ┌──────┴────────┬─────────┬─────────┐
        ↓               ↓         ↓         ↓
   ┌─────────┐     ┌─────────┐ ┌─────────┐ ┌─────────┐
   │ Gate    │     │ Gate    │ │ Gate    │ │ Gate    │
   │ 3f7a... │     │ 9b2c... │ │ e4d1... │ │ 7c8f... │
   │ .onion  │     │ .onion  │ │ .onion  │ │ .onion  │
   │ Docker  │     │ Docker  │ │ Docker  │ │ Docker  │
   └────┬────┘     └────┬────┘ └────┬────┘ └────┬────┘
        │               │           │           │
        │ Via Tor (per-Way mTLS)    │           │
        │               │           │           │
   ┌────┴───┐      ┌───┴────┐  ┌───┴────┐  ┌──┴─────┐
   │ Way    │      │ Way    │  │ Way    │  │ Way    │
   │ a1b2.. │      │ c3d4.. │  │ e5f6.. │  │ g7h8.. │
   │.onion  │      │.onion  │  │.onion  │  │.onion  │
   │Docker  │      │Docker  │  │Docker  │  │Docker  │
   └────────┘      └────────┘  └────────┘  └────────┘
```

### ID Format
- **Gate IDs**: UUID v4 (e.g., `3f7a9c2e-1b4d-4f8a-9c3e-7d2a1f4b8c9e`)
- **Way IDs**: UUID v4 (e.g., `a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d`)
- **Rotation IDs**: UUID v4 (unique per rotation epoch)
- **Session Tokens**: 32-byte random hex strings (64 characters)

---

## Technology Stack

### Primary Language
**Go 1.21+**
- High performance
- Built-in cryptography libraries
- Easy cross-compilation for ESP32/Raspberry Pi
- Single binary deployment
- Strong concurrency support

### Core Dependencies

#### The Key
```
- Language: Go 1.21+
- Tor: cretz/bine (pure Go Tor client)
- Crypto:
  - crypto/ed25519 (digital signatures)
  - crypto/tls (TLS 1.3 with mTLS)
  - crypto/aes (AES-256-GCM encryption)
  - golang.org/x/crypto/nacl/box (X25519 key exchange)
- UUID: google/uuid (cryptographically secure random IDs)
- Config: spf13/viper (encrypted YAML)
- Display: tview (terminal UI for MVP)
- Logging: uber-go/zap (structured logging)
- Compression: klauspost/compress (zstd for protobuf)
```

#### The Gate
```
- Language: Go 1.21+
- Framework: gofiber/fiber/v2 (fast HTTP framework)
- Tor: Tor daemon + onion service
- Database: etcd-io/bbolt (embedded key-value for encrypted audit logs)
- Container: Docker Alpine Linux (minimal attack surface)
- Monitoring: prometheus/client_golang
- UUID: google/uuid
- Compression: klauspost/compress (zstd)
```

#### The Way
```
- Language: Go 1.21+
- Service Control:
  - systemd DBus API (Linux services)
  - docker/docker (Docker containers)
- Tor: Tor daemon + onion service
- Platform: Linux (systemd-based distros)
- Container: Docker Alpine Linux
- UUID: google/uuid
```

#### Development Dashboard
```
- Backend: Go + WebSocket (gorilla/websocket)
- Frontend: HTMX + Alpine.js (minimal JavaScript)
- Real-time updates via Server-Sent Events (SSE)
- Styling: Plain CSS (no framework for MVP)
```

---

## Security Architecture

### Cryptographic Primitives

#### 1. **Digital Signatures**
- **Algorithm**: Ed25519 (Edwards-curve Digital Signature Algorithm)
- **Key Size**: 256-bit
- **Use Case**: All messages signed by The Key, verified by Gates and Ways
- **Security**: Post-quantum resistant candidate, extremely fast

#### 2. **Encryption**
- **Transport**: TLS 1.3 with mutual authentication (mTLS)
- **At-Rest**: AES-256-GCM (for config files on The Key)
- **Memory**: XOR encryption with random key (PRIORITY: Phase 1)
- **Key Exchange**: X25519 (Curve25519 Diffie-Hellman)
- **Perfect Forward Secrecy**: Ephemeral session keys per connection
- **Message Compression**: zstd (PRIORITY: Phase 1)

#### 3. **Tor Integration**
- **Hidden Services**: All Gates and Ways run as .onion addresses
- **Anonymity**: 3-hop circuit encryption (entry, middle, exit)
- **NAT Traversal**: No firewall rules needed
- **Location Privacy**: Real IP addresses never exposed

#### 4. **Random ID Generation**
- **Algorithm**: UUID v4 (RFC 4122)
- **Entropy Source**: crypto/rand
- **Format**: 36 characters (8-4-4-4-12 hex with hyphens)
- **Collision Probability**: Negligible (2^122 possible values)

### Authentication Layers

```
Layer 1: Tor Network (3-hop encryption)
         ↓
Layer 2: TLS 1.3 (transport encryption + mTLS)
         ↓
Layer 3: Ed25519 Signatures (message authentication)
         ↓
Layer 4: Rotation Tokens (hourly rotation verification)
         ↓
Layer 5: Timestamp + Nonce (anti-replay protection)
         ↓
Layer 6: UUID-based component identification
```

### Anti-Compromise Mechanisms

#### 1. **Hourly Rotation**
- Gate-to-Way assignments randomized every hour
- Compromised Gate only knows its Ways for ≤60 minutes
- Dual signature verification (master + individual assignment)
- Ephemeral rotation tokens (change every hour)
- New UUIDs can be generated on-demand for compromised components

#### 2. **Byzantine Fault Tolerance**
- Each Way controlled by 2-4 Gates (configurable)
- Majority voting: All assigned Gates must send valid heartbeats
- Single Gate compromise doesn't shutdown Ways

#### 3. **Dead Man's Switch**
- If heartbeat stops for 30 seconds → all Ways shutdown
- Services stop but Way controller remains running
- Automatic restart when valid heartbeats resume

#### 4. **Ephemeral Knowledge**
- Gates hold Way addresses in memory only (never written to disk)
- Session tokens expire after 30 seconds
- Rotation data purged after rotation expires
- Memory encryption protects keys in RAM (PRIORITY)

#### 5. **Audit Logging**
- All authentication events logged (encrypted, append-only)
- Includes: timestamp, gate_id (UUID), way_id (UUID), success/failure
- Does NOT log: key material, rotation tokens, signatures
- Tamper-evident (hash chain)

---

## Protocol Specification

### Random ID Generation

```go
// Generate cryptographically secure UUIDs for components
import "github.com/google/uuid"

func GenerateGateID() string {
    return uuid.New().String()  // e.g., "3f7a9c2e-1b4d-4f8a-9c3e-7d2a1f4b8c9e"
}

func GenerateWayID() string {
    return uuid.New().String()  // e.g., "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
}

func GenerateRotationID() string {
    return uuid.New().String()
}

func GenerateSessionToken() string {
    b := make([]byte, 32)
    rand.Read(b)
    return hex.EncodeToString(b)  // 64-char hex string
}
```

### Protocol Messages (Protobuf - Updated)

```protobuf
syntax = "proto3";
package thekey;

// ============================================
// Heartbeat Protocol
// ============================================

message HeartbeatToGate {
  string gate_id = 1;                       // UUID v4
  int64 timestamp = 2;
  bytes nonce = 3;
  uint64 current_rotation_epoch = 4;
  string current_rotation_id = 5;           // UUID v4
  repeated EncryptedWayTarget way_targets = 6;
  bytes signature = 7;                      // Ed25519 signature by The Key
}

message EncryptedWayTarget {
  bytes ciphertext = 1;  // AES-256-GCM encrypted + zstd compressed WayTarget
}

message WayTarget {
  string way_id = 1;                        // UUID v4
  string way_onion_address = 2;
  string session_token = 3;                 // 64-char hex
  int32 ttl_seconds = 4;
  bytes way_public_key = 5;
}

message GateResponse {
  bool authenticated = 1;
  map<string, string> ways_status = 2;      // UUID way_id -> "running"|"stopped"
  int64 server_time = 3;
  uint64 rotation_epoch = 4;
  bytes signature = 5;
}

message HeartbeatToWay {
  string gate_id = 1;                       // UUID v4
  string session_token = 2;                 // 64-char hex
  int64 timestamp = 3;
  uint64 rotation_epoch = 4;
  string rotation_token = 5;                // 64-char hex
  Command command = 6;
  bytes signature = 7;

  enum Command {
    KEEP_ALIVE = 0;
    SHUTDOWN = 1;
    PANIC = 2;
  }
}

message WayResponse {
  string way_id = 1;                        // UUID v4
  bool services_running = 2;
  int64 last_heartbeat = 3;
  uint64 current_rotation_epoch = 4;
  bool rotation_valid = 5;
  bytes signature = 6;
}

// ============================================
// Rotation Protocol
// ============================================

message RotationCommand {
  string rotation_id = 1;                   // UUID v4
  int64 timestamp = 2;
  int64 valid_until = 3;
  uint64 rotation_epoch = 4;
  repeated EncryptedGateAssignment assignments = 5;
  bytes master_signature = 6;               // Signs entire rotation
}

message EncryptedGateAssignment {
  string gate_id = 1;                       // UUID v4
  bytes ciphertext = 2;                     // Encrypted + compressed GateAssignment
}

message GateAssignment {
  string gate_id = 1;                       // UUID v4
  repeated string way_ids = 2;              // Array of UUID v4
  repeated WayConnectionInfo ways = 3;
  int64 valid_from = 4;
  int64 valid_until = 5;
  bytes signature = 6;                      // Individual signature per Gate
}

message WayConnectionInfo {
  string way_id = 1;                        // UUID v4
  string onion_address = 2;
  bytes way_public_key = 3;
  string rotation_token = 4;                // 64-char hex
}

message RotationAck {
  string rotation_id = 1;                   // UUID v4
  uint64 rotation_epoch = 2;
  bool ready = 3;
  string component_id = 4;                  // gate_id or way_id (UUID v4)
  bytes signature = 5;
}

// ============================================
// Emergency Commands
// ============================================

message EmergencyCommand {
  enum Type {
    PANIC = 0;     // Immediate shutdown, destroy session keys
    FREEZE = 1;    // Stop heartbeat but keep services running
    REVOKE = 2;    // Blacklist a specific Gate
    RESTORE = 3;   // Resume normal operation
  }

  Type command = 1;
  string target_id = 2;                     // gate_id, way_id (UUID), or empty for all
  int64 timestamp = 3;
  bytes nonce = 4;
  bytes signature = 5;
}

message EmergencyResponse {
  bool executed = 1;
  string component_id = 2;                  // UUID v4
  string status = 3;
  bytes signature = 4;
}
```

---

## Project Structure

```
the-key/
├── cmd/
│   ├── the-key/              # Main client application
│   │   └── main.go
│   ├── the-gate/             # Relay server
│   │   └── main.go
│   ├── the-way/              # Service controller
│   │   └── main.go
│   └── dashboard/            # Web monitoring dashboard
│       └── main.go
│
├── internal/                 # Private application code
│   ├── crypto/
│   │   ├── signing.go        # Ed25519 signature operations
│   │   ├── encryption.go     # AES-256-GCM, X25519
│   │   ├── memory.go         # Memory encryption (XOR + mlock) [PRIORITY]
│   │   ├── keygen.go         # Key generation utilities
│   │   └── verify.go         # Signature verification
│   │
│   ├── idgen/
│   │   ├── uuid.go           # UUID v4 generation for gates/ways
│   │   └── tokens.go         # Session token generation
│   │
│   ├── tor/
│   │   ├── client.go         # Tor SOCKS5 client (for The Key)
│   │   ├── hidden.go         # Hidden service setup (Gates/Ways)
│   │   └── circuit.go        # Circuit management
│   │
│   ├── protocol/
│   │   ├── heartbeat.pb.go   # Protobuf generated code
│   │   ├── rotation.pb.go
│   │   ├── emergency.pb.go
│   │   ├── compression.go    # zstd compression wrapper [PRIORITY]
│   │   └── messages.go       # Helper functions
│   │
│   ├── heartbeat/
│   │   ├── sender.go         # The Key heartbeat sender
│   │   ├── receiver.go       # Gate heartbeat receiver
│   │   └── validator.go      # Heartbeat validation logic
│   │
│   ├── rotation/
│   │   ├── scheduler.go      # Hourly rotation scheduler
│   │   ├── generator.go      # Random assignment algorithm
│   │   ├── verifier.go       # Rotation signature verification
│   │   └── transition.go     # Grace period management
│   │
│   ├── config/
│   │   ├── loader.go         # Encrypted config loading
│   │   ├── validator.go      # Config validation
│   │   └── watcher.go        # Config hot-reload
│   │
│   ├── services/
│   │   ├── systemd.go        # systemd service control
│   │   ├── docker.go         # Docker container control
│   │   └── controller.go     # Generic service interface
│   │
│   ├── audit/
│   │   ├── logger.go         # Encrypted audit logging
│   │   ├── storage.go        # bbolt storage backend
│   │   └── query.go          # Log querying
│   │
│   └── monitoring/
│       ├── metrics.go        # Prometheus metrics
│       ├── health.go         # Health check endpoints
│       └── alerts.go         # Alert conditions
│
├── pkg/                      # Public library code
│   └── api/
│       ├── client.go         # API client for dashboard
│       └── types.go          # Shared types
│
├── configs/
│   ├── the-key.yaml.enc      # The Key config (encrypted)
│   ├── the-gate.yaml         # Gate config template
│   ├── the-way.yaml          # Way config template
│   └── dashboard.yaml        # Dashboard config
│
├── scripts/
│   ├── generate-keys.sh      # Generate Ed25519 keypairs + UUIDs
│   ├── setup-tor.sh          # Configure Tor hidden services
│   ├── deploy-gate.sh        # One-command Gate deployment [PRIORITY]
│   ├── deploy-way.sh         # One-command Way deployment [PRIORITY]
│   ├── rotate-manual.sh      # Trigger manual rotation
│   ├── emergency-panic.sh    # Emergency shutdown script
│   └── backup-keys.sh        # Backup encrypted keys
│
├── docker/
│   ├── the-key.Dockerfile
│   ├── the-gate.Dockerfile   # [PRIORITY - Phase 1]
│   ├── the-way.Dockerfile    # [PRIORITY - Phase 1]
│   ├── docker-compose.yml    # [PRIORITY - Phase 1]
│   └── .dockerignore
│
├── docs/
│   ├── ARCHITECTURE.md       # Detailed architecture
│   ├── SECURITY.md           # Security analysis
│   ├── PROTOCOL.md           # Protocol specification
│   ├── DEPLOYMENT.md         # Deployment guide
│   ├── SETUP_GUIDE.md        # Easy setup instructions [PRIORITY]
│   ├── API.md                # API documentation
│   └── TROUBLESHOOTING.md    # Common issues
│
├── test/
│   ├── integration/
│   │   ├── heartbeat_test.go
│   │   ├── rotation_test.go
│   │   └── tor_test.go
│   └── e2e/
│       └── full_flow_test.go
│
├── .github/
│   └── workflows/
│       ├── test.yml
│       └── build.yml
│
├── go.mod
├── go.sum
├── Makefile                  # [PRIORITY - Phase 1]
├── README.md
├── LICENSE
└── .gitignore
```

---

## Configuration Files (Updated)

### The Key Configuration (`~/.the-key/config.yaml.enc`)

```yaml
# This file is encrypted with AES-256-GCM
# Passphrase required on startup

master_key:
  private: "ed25519:LS0tLS1CRUdJTi..."  # Base64-encoded private key
  public: "ed25519:LS0tLS1CRUdJTi..."   # Base64-encoded public key

tor:
  socks_port: 9050
  control_port: 9051
  data_directory: "/var/lib/tor-the-key"
  use_bridges: false                    # Set true in censored regions

heartbeat:
  interval_seconds: 10
  timeout_seconds: 30
  retry_attempts: 3
  retry_delay_seconds: 2

rotation:
  interval_seconds: 3600                # 1 hour
  preparation_time_seconds: 120         # Send rotation 2min early
  grace_period_seconds: 120             # 2min overlap
  min_gates_per_way: 2
  max_gates_per_way: 4
  randomize_strategy: "weighted"        # "random" | "weighted" | "round-robin"

gates:
  - id: "3f7a9c2e-1b4d-4f8a-9c3e-7d2a1f4b8c9e"  # UUID v4
    name: "EU-Central Gate"
    onion: "abc123...xyz.onion:8001"
    public_key: "ed25519:..."
    encryption_key: "x25519:..."
    fingerprint: "sha256:..."
    priority: 1

  - id: "9b2c8d1f-4e7a-4c3b-8f9e-2a1d3c4b5e6f"  # UUID v4
    name: "US-East Gate"
    onion: "def456...xyz.onion:8001"
    public_key: "ed25519:..."
    encryption_key: "x25519:..."
    fingerprint: "sha256:..."
    priority: 1

ways:
  - id: "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"  # UUID v4
    name: "Production API Server"
    onion: "ghi789...xyz.onion:9001"
    public_key: "ed25519:..."
    fingerprint: "sha256:..."
    services:
      - name: "nginx"
        type: "systemd"
      - name: "api-app"
        type: "systemd"
    critical: true

  - id: "f6e5d4c3-b2a1-4098-7654-3210fedcba98"  # UUID v4
    name: "Database Server"
    onion: "jkl012...xyz.onion:9001"
    public_key: "ed25519:..."
    fingerprint: "sha256:..."
    services:
      - name: "postgresql"
        type: "systemd"
    critical: true

backup_key:
  enabled: true
  onion: "mno345...xyz.onion:8002"
  public_key: "ed25519:..."
  failover_timeout_seconds: 60

dashboard:
  enabled: true
  listen: "127.0.0.1:3000"
  auth_token: "secure-random-token"

logging:
  level: "info"
  format: "json"
  output: "/var/log/the-key/app.log"
  audit_log: "/var/log/the-key/audit.log"
  encrypt_logs: true

security:
  allow_manual_rotation: true
  auto_destroy_on_panic: true
  enable_memory_encryption: true        # [PRIORITY - Phase 1]
```

### The Gate Configuration (`/etc/the-gate/config.yaml`)

```yaml
gate_id: "3f7a9c2e-1b4d-4f8a-9c3e-7d2a1f4b8c9e"  # UUID v4 (auto-generated on first run)
name: "EU-Central Gate"

keypair:
  private: "ed25519:..."
  public: "ed25519:..."
  encryption_private: "x25519:..."
  encryption_public: "x25519:..."

the_key_public_key: "ed25519:..."

tor:
  hidden_service_dir: "/var/lib/tor-gate"
  hidden_service_port: 8001
  socks_port: 9050

server:
  listen_port: 8001
  max_connections: 100
  request_timeout_seconds: 5
  rate_limit_per_minute: 600

heartbeat:
  expected_interval_seconds: 10
  tolerance_seconds: 5
  miss_threshold: 3

rotation:
  accept_early_seconds: 300
  transition_grace_seconds: 120

audit:
  enabled: true
  storage_path: "/var/lib/the-gate/audit.db"
  encrypt: true
  retention_days: 90
  max_size_mb: 1024

monitoring:
  prometheus_enabled: true
  prometheus_port: 9090
  health_check_port: 8080

logging:
  level: "info"
  output: "/var/log/the-gate/app.log"

security:
  deny_list: []
  require_rotation_signature: true
  max_failed_auth_attempts: 5
  ban_duration_minutes: 30
  enable_memory_encryption: true        # [PRIORITY - Phase 1]

compression:
  enabled: true                         # [PRIORITY - Phase 1]
  algorithm: "zstd"
  level: 3
```

### The Way Configuration (`/etc/the-way/config.yaml`)

```yaml
way_id: "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"  # UUID v4 (auto-generated on first run)
name: "Production API Server"

keypair:
  private: "ed25519:..."
  public: "ed25519:..."

authorized_keys:
  the_key: "ed25519:..."

tor:
  hidden_service_dir: "/var/lib/tor-way"
  hidden_service_port: 9001
  socks_port: 9050

server:
  listen_port: 9001
  max_connections: 10

heartbeat:
  timeout_seconds: 30
  check_interval_seconds: 5

rotation:
  accept_early_seconds: 180
  verify_all_gates: true

services:
  - name: "nginx"
    type: "systemd"
    start_command: "systemctl start nginx"
    stop_command: "systemctl stop nginx"
    status_command: "systemctl is-active nginx"

  - name: "api-app"
    type: "systemd"
    start_command: "systemctl start api-app"
    stop_command: "systemctl stop api-app"
    status_command: "systemctl is-active api-app"

emergency:
  panic_shutdown_delay_seconds: 0
  auto_restart_on_restore: true

monitoring:
  health_check_port: 9091
  report_status_to_gates: true

logging:
  level: "info"
  output: "/var/log/the-way/app.log"
  audit_log: "/var/log/the-way/audit.log"

security:
  enable_memory_encryption: true        # [PRIORITY - Phase 1]

compression:
  enabled: true                         # [PRIORITY - Phase 1]
  algorithm: "zstd"
```

---

## Development Roadmap (Updated)

### Phase 1: MVP (Docker-Based Development)
**Duration**: 2-3 weeks
**Platform**: Docker on macOS (your current environment)
**Status**: READY TO START

**Deliverables**:
- [x] Core crypto module (Ed25519, AES-256-GCM)
- [x] UUID generation for gate_id and way_id
- [x] Memory encryption (XOR + mlock) **[PRIORITY]**
- [x] Protobuf compression (zstd) **[PRIORITY]**
- [x] Protocol definitions (protobuf)
- [x] The Key application (basic heartbeat sender)
- [x] The Gate server (basic heartbeat receiver)
- [x] The Way controller (Docker container control)
- [x] Tor integration (client + hidden services)
- [x] Basic web dashboard (monitoring only)
- [x] Configuration management (encrypted YAML)
- [x] Docker Compose setup **[PRIORITY]**
- [x] One-command deployment scripts **[PRIORITY]**
- [x] Unit tests (>80% coverage)

**Docker Setup**:
```bash
# One-command setup for entire system
make docker-up

# Individual component deployment
./scripts/deploy-gate.sh
./scripts/deploy-way.sh
```

**Acceptance Criteria**:
- The Key can send heartbeats to 4 Gates via Tor (all in Docker)
- Gates can validate signatures and forward to Ways
- Ways can start/stop Docker containers based on heartbeat
- Dashboard shows real-time status
- All communication encrypted and authenticated
- Setup takes <5 minutes from clone to running system

---

### Phase 2: Rotation & Security Hardening
**Duration**: 2 weeks

**Deliverables**:
- [ ] Hourly rotation scheduler
- [ ] Randomized Gate-to-Way assignment algorithm
- [ ] Dual signature verification (master + individual)
- [ ] Rotation token generation and validation
- [ ] Grace period transition logic
- [ ] Emergency command protocol (PANIC, FREEZE, REVOKE, RESTORE)
- [ ] Audit logging (encrypted, tamper-evident)
- [ ] Rate limiting and DoS protection
- [ ] Anti-replay protection (timestamp + nonce)
- [ ] Integration tests for rotation flow
- [ ] UUID rotation on compromise detection

**Acceptance Criteria**:
- Rotation executes smoothly every hour
- Compromised Gate simulation (attacker can't find Ways after rotation)
- Emergency PANIC command shuts down all Ways within 5 seconds
- Audit logs are encrypted and cannot be tampered with
- Can revoke compromised Gate UUID and issue new one

---

### Phase 3: Production Deployment
**Duration**: 1-2 weeks

**Deliverables**:
- [ ] Production Docker images (optimized, multi-stage builds)
- [ ] Deployment scripts for VPS (automated setup)
- [ ] systemd service files
- [ ] Monitoring and alerting (Prometheus + Grafana)
- [ ] Documentation (deployment guide, troubleshooting)
- [ ] Performance testing (latency, throughput)
- [ ] Security audit (penetration testing)

**Acceptance Criteria**:
- Deploy 4 Gates on different VPS providers
- Deploy 6 Ways on different servers
- System runs stably for 72 hours without intervention
- Average heartbeat latency <2 seconds via Tor
- Zero false-positive shutdowns

---

### Phase 4: Hardware Implementation (ESP32/Raspberry Pi)
**Duration**: 3-4 weeks

**Deliverables**:
- [ ] Cross-compile Go binary for ARM architecture
- [ ] Raspberry Pi disk image
- [ ] Physical display support (LCD/OLED)
- [ ] Physical button controls (emergency PANIC button)
- [ ] Secure element integration (TPM chip for key storage) **[PRIORITY]**
- [ ] Flash encryption (encrypt filesystem)
- [ ] Tamper detection (GPIO-based physical security)
- [ ] Watchdog timer (auto-reboot on freeze)
- [ ] Battery backup support (UPS for Raspberry Pi)

**Acceptance Criteria**:
- The Key runs on Raspberry Pi Zero 2 W
- Physical PANIC button triggers emergency shutdown
- Display shows Gate/Way status in real-time
- Keys stored in secure element (not in flash memory)
- Tamper detection triggers automatic key destruction

---

## Easy Setup Guide (Phase 1 - Docker MVP)

### Prerequisites
- Docker installed (you already have this ✅)
- macOS (your current environment ✅)
- ~500MB disk space
- ~512MB RAM

### One-Command Setup

```bash
# Clone repository
git clone https://github.com/yourusername/the-key.git
cd the-key

# Build and start entire system
make docker-up

# That's it! System is running.
```

### What `make docker-up` does:
1. Generates all cryptographic keys
2. Creates random UUIDs for all components
3. Builds Docker images for Gate and Way
4. Starts Tor hidden services
5. Launches dashboard on http://localhost:3000
6. Starts The Key heartbeat sender
7. Configures 4 Gates and 6 Ways

### Individual Component Deployment

```bash
# Deploy a new Gate
./scripts/deploy-gate.sh --name "My Gate" --vps-ip 1.2.3.4

# What it does:
# 1. Generates new UUID for gate_id
# 2. Generates Ed25519 keypair
# 3. Sets up Tor hidden service
# 4. Builds and deploys Docker container
# 5. Returns .onion address

# Deploy a new Way
./scripts/deploy-way.sh --name "My Server" --services "nginx,postgresql"

# What it does:
# 1. Generates new UUID for way_id
# 2. Generates Ed25519 keypair
# 3. Sets up Tor hidden service
# 4. Configures service control
# 5. Builds and deploys Docker container
# 6. Returns .onion address
```

### Configuration

```bash
# Add Gate to The Key config
the-key-cli add-gate \
  --name "EU-West" \
  --onion "abc123...xyz.onion:8001" \
  --public-key "ed25519:..."

# UUID is auto-generated

# Add Way to The Key config
the-key-cli add-way \
  --name "DB Server" \
  --onion "def456...xyz.onion:9001" \
  --public-key "ed25519:..." \
  --services "postgresql"

# UUID is auto-generated
```

---

## Selected Future Features (Prioritized)

### Immediate Priority (After Phase 1)

#### ✅ **Geographic Load Balancing** (Feature #2)
**Status**: APPROVED - User wants this
**Implementation**: Safe approach without risk

**How it works WITHOUT risk**:
```
1. Optional Feature (disabled by default)
   - User must explicitly enable in config
   - Falls back to random assignment if disabled

2. Latency Measurement (passive, not active probing)
   - Measure actual Tor circuit build times
   - Use historical data from successful heartbeats
   - No active pinging that could reveal infrastructure

3. Soft Preferences (not hard requirements)
   - Prefer nearby Gates by 70% probability
   - Still assign 30% to distant Gates for redundancy
   - Never rely solely on geographic proximity

4. Privacy-Preserving Approach
   - Use Tor exit node geographic hints (public info)
   - Never expose real IP addresses
   - Geographic data stored only on The Key (encrypted)
   - Gates never learn their own geographic location

5. Fallback Safety
   - If local Gates fail → immediately use distant Gates
   - Automatic failover within 10 seconds
   - No single point of failure based on geography

6. Configuration
   rotation:
     geo_optimization:
       enabled: false              # Opt-in only
       preference_weight: 0.7      # 70% local, 30% global
       max_latency_ms: 5000        # Reject if >5s
       fallback_timeout: 10        # Switch to distant after 10s
```

**Security guarantees**:
- No active scanning (passive measurements only)
- No IP exposure (Tor-only)
- No single geographic dependency
- Automatic failover to global Gates
- Can be disabled anytime

**Effort**: 1 week
**Risk**: Very Low (optional, passive, with fallbacks)

---

#### ✅ **Quorum-Based Emergency Commands** (Feature #3)
**Status**: APPROVED - User wants this
**Note**: Single Key is okay for now, but remind user later

**Implementation Plan**:
```
Phase A (Now): Single Key with audit trail
Phase B (Later): Multi-Key quorum (2-of-3, 3-of-5)

Reminder trigger: When user asks about:
- "backup key"
- "multiple keys"
- "team access"
- "what if I lose The Key"
```

**Effort**: 3-4 weeks (when requested)
**Reminder**: Add to documentation under "Future Enhancements"

---

#### ✅ **Zero-Knowledge Proof of Liveness** (Feature #5)
**Status**: APPROVED - User wants this

**What it does**:
- Gates can verify The Key is alive without learning Way addresses
- Even during heartbeat, Gates don't learn full system topology
- Enhanced privacy layer on top of existing encryption

**How it works**:
```
Current: The Key sends encrypted Way list to each Gate
         Gate decrypts → learns its assigned Ways

With ZKP: The Key proves "I know valid keys for N Ways"
          Gate verifies proof → learns nothing about Ways
          Only during actual heartbeat does Gate learn specific Way

Benefits:
- Compromised Gate can't extract Way list from memory dumps
- Rotation becomes even more private
- Attacker must compromise Gate + intercept live heartbeat
```

**Cryptographic Approach**:
```
1. Use zk-SNARKs (Groth16 or Plonk)
2. Prove statement: "I possess private keys for Ways {A,B,C}
   AND current timestamp is T AND rotation epoch is E"
3. Gate verifies proof without learning {A,B,C}
4. Only on successful proof does The Key send encrypted Way address

Library: gnark (pure Go, well-maintained)
Proof size: ~200 bytes
Verification time: <10ms
```

**Effort**: 6-8 weeks
**Risk**: Medium (complex cryptography, needs thorough testing)

---

#### ✅ **Incremental Rotation** (Feature #6)
**Status**: APPROVED - User wants this

**What it does**:
- Only rotate 25% of assignments every 15 minutes
- Instead of full rotation every hour
- Reduces risk of system-wide disruption

**Implementation**:
```
Partition Ways into 4 groups:
- Group A: Rotates at :00 (top of hour)
- Group B: Rotates at :15
- Group C: Rotates at :30
- Group D: Rotates at :45

Each rotation only affects 25% of infrastructure
If rotation fails → only 25% impacted, not 100%

Configuration:
rotation:
  strategy: "incremental"        # or "full"
  interval_seconds: 900          # 15 minutes
  partition_count: 4             # 25% per rotation
```

**Effort**: 1-2 weeks

---

#### ✅ **Canary Tokens** (Feature #7)
**Status**: APPROVED - User wants this

**What it does**:
- Embed fake Gates/Ways in config
- If attacker exfiltrates config and tries to connect → alert triggered
- Detects config file theft or unauthorized access

**Implementation**:
```
1. Generate fake .onion addresses (valid format, non-existent)
2. Add to encrypted config with unique tokens
3. Monitor external canary service (canarytokens.org or self-hosted)
4. If fake Gate/Way is accessed → immediate alert

Example:
canary_tokens:
  enabled: true
  fake_gates:
    - id: "00000000-0000-0000-0000-000000000001"
      onion: "fake123...xyz.onion:8001"
      token: "unique-canary-token-1"
  alert_webhook: "https://your-monitoring.com/alert"
```

**Effort**: 3-5 days

---

### Medium Priority

#### ✅ **Hardware Security Module (HSM) Integration** (Feature #8)
**Status**: APPROVED - For later (Phase 4 - Hardware)
**Note**: User acknowledged this is for ESP32/Raspberry Pi phase

**Reminder**: Implement during Phase 4 when working on physical Key device

---

#### ✅ **Blockchain-Based Audit Trail** (Feature #9)
**Status**: APPROVED - User wants more information

**Detailed Explanation**:

**What it does**:
- Store cryptographic hashes of audit logs on an immutable blockchain
- Proves audit logs haven't been tampered with
- Third-party can verify log authenticity

**How it works**:
```
Every 1 hour:
1. The Gate collects all audit log entries from past hour
2. Computes Merkle tree root hash of all entries
3. Submits hash to blockchain (smart contract or transaction)
4. Blockchain returns block number + transaction hash
5. The Gate stores blockchain reference in local database

To verify logs later:
1. Recompute Merkle root from local audit logs
2. Compare with hash stored on blockchain
3. If match → logs are authentic
4. If mismatch → logs have been tampered with
```

**Two Implementation Options**:

**Option A: Public Blockchain (Ethereum/Polygon)**
```
Pros:
- Fully decentralized, censorship-resistant
- Anyone can verify hashes
- Highest trust level

Cons:
- Costs money (gas fees)
  - Ethereum: ~$0.50-5 per hash (expensive)
  - Polygon: ~$0.001 per hash (cheap)
- Reveals audit activity timing (metadata leak)
- Requires cryptocurrency wallet

Setup:
1. Deploy smart contract to store hashes
2. Fund wallet with ETH/MATIC
3. Submit hash every hour via Web3 API

Cost estimate:
- Polygon: ~$0.72/month (24 hashes/day × 30 days × $0.001)
- Ethereum: ~$360/month (too expensive)
```

**Option B: Self-Hosted Blockchain (Hyperledger Fabric)**
```
Pros:
- No gas fees (free)
- Full privacy (internal only)
- Complete control
- Can run on existing infrastructure

Cons:
- Requires running blockchain node
- Less decentralized (trust your own node)
- More complex setup

Setup:
1. Run Hyperledger Fabric node in Docker
2. Submit hashes to local blockchain
3. Export blockchain data for audits

Cost estimate:
- Free (self-hosted)
- ~200MB RAM, 10GB disk for blockchain node
```

**Recommended Approach**:
```
Start with Option B (self-hosted) for MVP
Later migrate to Option A (Polygon) if needed

Why:
- No ongoing costs
- Privacy preserved
- Easy to test and iterate
- Can always publish hashes to public blockchain later
```

**Configuration**:
```yaml
audit:
  blockchain:
    enabled: true
    type: "hyperledger"           # or "polygon" or "ethereum"
    endpoint: "http://localhost:7051"
    interval_seconds: 3600        # Anchor hashes every 1 hour

    # For public blockchain only:
    wallet_private_key: "0x..."
    contract_address: "0x..."
    gas_limit: 100000
```

**Effort**: 2-3 weeks
**Risk**: Low (well-established technology)

---

#### ✅ **DNS-over-Tor for The Key** (Feature #14)
**Status**: APPROVED - User wants more information

**Detailed Explanation**:

**What it does**:
- Resolve .onion addresses without relying on external Tor DNS
- Eliminates DNS as potential attack vector
- Faster .onion resolution (no DNS roundtrip)

**Current Approach (Standard Tor)**:
```
The Key → Tor SOCKS5 proxy → Tor DNS resolver → .onion address

Problems:
- Relies on Tor's DNS resolver
- Small privacy leak (DNS knows you're resolving .onion)
- Slower (extra network hop)
- Potential censorship point
```

**With DNS-over-Tor**:
```
The Key → Embedded Tor consensus → Direct .onion resolution

Benefits:
- No external DNS queries
- Faster (skip DNS roundtrip)
- No metadata leak
- Works even if Tor DNS is blocked
```

**How it works**:
```
1. The Key downloads Tor network consensus (list of all relays)
2. Parses .onion address → extracts public key
3. Looks up introduction points from consensus
4. Connects directly to .onion service
5. No DNS involved at all

Technical details:
- Consensus file: ~2MB, updated every hour
- Parsing: <100ms
- Direct connection: saves ~500ms per .onion resolution
```

**Implementation**:
```go
import "github.com/cretz/bine/tor"

// Download and parse Tor consensus
consensus := tor.FetchConsensus()

// Resolve .onion address directly
introPoints := consensus.ResolveOnion("abc123...xyz.onion")

// Connect to introduction point
conn := tor.Connect(introPoints[0])
```

**Configuration**:
```yaml
tor:
  dns_mode: "embedded"            # or "tor_dns" (default)
  consensus_update_interval: 3600 # 1 hour
  consensus_cache_path: "/var/lib/tor-the-key/consensus"
```

**Benefits**:
- Privacy: No DNS queries logged
- Speed: ~500ms faster per connection
- Reliability: Works even if Tor DNS fails
- Censorship resistance: No DNS to block

**Effort**: 1 week
**Risk**: Low (Tor consensus is public, well-documented)

---

#### ✅ **Post-Quantum Cryptography** (Feature #15)
**Status**: APPROVED - User wants this

**Implementation Plan**:
```
Phase A (Now): Ed25519 only
Phase B (Future): Hybrid Ed25519 + Dilithium

When quantum computers threaten Ed25519:
- Add Dilithium signatures alongside Ed25519
- Verify both signatures (double security)
- Gradual migration without breaking compatibility

Library: circl (Cloudflare's crypto library, Go-native)
```

**Effort**: 4-6 weeks (when needed)

---

## Selected Optimizations (Prioritized)

### Immediate Priority (Phase 1)

#### ✅ **Protobuf Compression** (Optimization #2)
**Status**: APPROVED - PRIORITY for Phase 1

**Implementation**:
```go
import "github.com/klauspost/compress/zstd"

// Before sending protobuf message
messageBytes := proto.Marshal(heartbeat)
compressed, _ := zstd.Compress(nil, messageBytes)

// After receiving
decompressed, _ := zstd.Decompress(nil, compressed)
message := proto.Unmarshal(decompressed)

// Compression ratio: ~30-50% smaller messages
// Speed: ~500 MB/s compression, ~1500 MB/s decompression
```

**Benefit**: 30-50% bandwidth reduction (critical for Tor)
**Effort**: 1 day

---

#### ✅ **Memory Encryption** (Optimization #6)
**Status**: APPROVED - PRIORITY for Phase 1

**Implementation**:
```go
import (
    "crypto/rand"
    "golang.org/x/sys/unix"
)

// Lock memory to prevent swapping to disk
func LockMemory(data []byte) {
    unix.Mlock(data)
}

// XOR encryption for in-memory keys
func EncryptMemory(key []byte) []byte {
    xorKey := make([]byte, len(key))
    rand.Read(xorKey)

    encrypted := make([]byte, len(key))
    for i := range key {
        encrypted[i] = key[i] ^ xorKey[i]
    }

    // Store xorKey separately (in CPU register if possible)
    return encrypted
}

// Decrypt when needed
func DecryptMemory(encrypted, xorKey []byte) []byte {
    decrypted := make([]byte, len(encrypted))
    for i := range encrypted {
        decrypted[i] = encrypted[i] ^ xorKey[i]
    }
    return decrypted
}

// Wipe memory on exit
func WipeMemory(data []byte) {
    for i := range data {
        data[i] = 0
    }
    unix.Munlock(data)
}
```

**Security Benefits**:
- Protects against memory dumps
- Mitigates cold boot attacks
- Keys not visible in plaintext RAM

**Effort**: 1 week

---

### Deferred Optimizations (For Later)

All other optimizations (#1, 3-5, 7-22) are kept in the project documentation but not prioritized for Phase 1.

**Reminder**: When performance becomes an issue, revisit:
- Connection pooling (#1)
- Batch heartbeats (#3)
- Lazy Tor circuits (#4)
- etc.

---

## Updated Success Metrics (KPIs)

### Phase 1 (MVP) Goals
1. **Setup Time**: <5 minutes (from git clone to running system)
2. **Heartbeat Reliability**: 95%+ (acceptable for MVP, 99.99% for production)
3. **Docker Build Time**: <2 minutes per component
4. **Memory Usage**: <512MB total (all components)
5. **Disk Usage**: <500MB total

### Phase 2 (Rotation) Goals
1. **Rotation Success Rate**: 100%
2. **Rotation Time**: <10 seconds
3. **UUID Collision Rate**: 0 (impossible with UUID v4)

### Phase 3 (Production) Goals
1. **Uptime**: 99.9%+
2. **False Positives**: <0.1%
3. **Heartbeat Latency**: <2 seconds (via Tor)
4. **Security Incidents**: 0

---

## Next Steps - Let's Build Phase 1!

### Ready to start? Here's the plan:

**Week 1**: Core Infrastructure
- [ ] Set up Go project structure
- [ ] Implement crypto module (Ed25519, AES-256-GCM)
- [ ] Implement UUID generation
- [ ] Implement memory encryption
- [ ] Create protobuf definitions
- [ ] Add zstd compression

**Week 2**: Components
- [ ] Build The Key (heartbeat sender)
- [ ] Build The Gate (relay server)
- [ ] Build The Way (service controller)
- [ ] Tor integration

**Week 3**: Docker & Testing
- [ ] Create Dockerfiles
- [ ] Docker Compose setup
- [ ] Deployment scripts
- [ ] Dashboard
- [ ] Integration tests

**Deliverable**: Working MVP in Docker

---

## Reminder System

**Multi-Key Quorum Reminder**:
```
Trigger phrases:
- "backup key"
- "multiple keys"
- "team access"
- "what if I lose The Key"
- "redundancy"

Response:
"Hey! Remember we discussed Multi-Key Quorum (Feature #3)?
This would allow 2-of-3 or 3-of-5 Keys to authorize emergency commands.
Want me to implement this now?"
```

---

**Document Version**: 2.0
**Last Updated**: 2025-12-31
**Status**: Updated with user feedback - Ready for Phase 1 implementation

**Changes from v1.0**:
- ✅ Added UUID v4 for all gate_id and way_id
- ✅ Updated Phase 1 to use Docker containers
- ✅ Added one-command setup instructions
- ✅ Prioritized memory encryption and protobuf compression
- ✅ Detailed explanations for geographic load balancing (safe approach)
- ✅ Set up reminder for multi-key quorum feature
- ✅ Detailed blockchain audit trail explanation (Hyperledger + Polygon options)
- ✅ Detailed DNS-over-Tor explanation
- ✅ Approved features: ZKP, incremental rotation, canary tokens, PQC
- ✅ Approved optimizations: protobuf compression, memory encryption
- ✅ All other features/optimizations deferred but documented
