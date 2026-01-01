#!/bin/bash
# Setup script for The Key system
# Generates keys and configurations for all components

set -e

echo "=== The Key - Setup Script ==="
echo ""

# Colors
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Create directories
echo -e "${BLUE}Creating directories...${NC}"
mkdir -p configs logs/the-key logs/gate-1 logs/gate-2 logs/way-1

# Generate keys for The Key
echo -e "${BLUE}Generating keys for The Key...${NC}"
KEY_OUTPUT=$(go run tools/keygen/main.go)

# Extract keys using grep and awk
THE_KEY_PRIVATE=$(echo "$KEY_OUTPUT" | grep "Private Key" -A 1 | tail -1)
THE_KEY_PUBLIC=$(echo "$KEY_OUTPUT" | grep "Public Key" -A 1 | tail -1)

echo -e "${GREEN}✓ The Key keys generated${NC}"

# Generate keys for Gate 1
echo -e "${BLUE}Generating keys for Gate 1...${NC}"
GATE1_OUTPUT=$(go run tools/keygen/main.go)
GATE1_ID=$(echo "$GATE1_OUTPUT" | grep "Gate ID:" | awk '{print $3}')
GATE1_PRIVATE=$(echo "$GATE1_OUTPUT" | grep "Private Key" -A 1 | tail -1)
GATE1_PUBLIC=$(echo "$GATE1_OUTPUT" | grep "Public Key" -A 1 | tail -1)
GATE1_ENC_KEY=$(echo "$GATE1_OUTPUT" | grep "Encryption Key" -A 1 | tail -1)

echo -e "${GREEN}✓ Gate 1 keys generated (ID: $GATE1_ID)${NC}"

# Generate keys for Gate 2
echo -e "${BLUE}Generating keys for Gate 2...${NC}"
GATE2_OUTPUT=$(go run tools/keygen/main.go)
GATE2_ID=$(echo "$GATE2_OUTPUT" | grep "Gate ID:" | awk '{print $3}')
GATE2_PRIVATE=$(echo "$GATE2_OUTPUT" | grep "Private Key" -A 1 | tail -1)
GATE2_PUBLIC=$(echo "$GATE2_OUTPUT" | grep "Public Key" -A 1 | tail -1)
GATE2_ENC_KEY=$(echo "$GATE2_OUTPUT" | grep "Encryption Key" -A 1 | tail -1)

echo -e "${GREEN}✓ Gate 2 keys generated (ID: $GATE2_ID)${NC}"

# Generate keys for Way 1
echo -e "${BLUE}Generating keys for Way 1...${NC}"
WAY1_OUTPUT=$(go run tools/keygen/main.go)
WAY1_ID=$(echo "$WAY1_OUTPUT" | grep "Way ID:" | awk '{print $3}')
WAY1_PRIVATE=$(echo "$WAY1_OUTPUT" | grep "Private Key" -A 1 | tail -1)
WAY1_PUBLIC=$(echo "$WAY1_OUTPUT" | grep "Public Key" -A 1 | tail -1)

echo -e "${GREEN}✓ Way 1 keys generated (ID: $WAY1_ID)${NC}"

# Create The Key config
echo -e "${BLUE}Creating The Key configuration...${NC}"
cat > configs/the-key.yaml <<EOF
master_key:
  private: "$THE_KEY_PRIVATE"
  public: "$THE_KEY_PUBLIC"

tor:
  socks_port: 9050
  control_port: 9051
  data_directory: "/var/lib/tor-the-key"
  use_bridges: false

heartbeat:
  interval_seconds: 10
  timeout_seconds: 30
  retry_attempts: 3
  retry_delay_seconds: 2

rotation:
  interval_seconds: 3600
  preparation_time_seconds: 120
  grace_period_seconds: 120
  min_gates_per_way: 2
  max_gates_per_way: 4
  randomize_strategy: "weighted"

gates:
  - id: "$GATE1_ID"
    name: "Gate 1"
    onion: "gateaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"
    public_key: "$GATE1_PUBLIC"
    priority: 10

  - id: "$GATE2_ID"
    name: "Gate 2"
    onion: "gatebaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"
    public_key: "$GATE2_PUBLIC"
    priority: 10

ways:
  - id: "$WAY1_ID"
    name: "Way 1"
    onion: "waycaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"
    public_key: "$WAY1_PUBLIC"
    services:
      - name: "test-service"
        type: "docker"
        start_command: "docker start test-service"
        stop_command: "docker stop test-service"

backup_key:
  enabled: false

dashboard:
  enabled: true
  listen: "0.0.0.0:3000"

logging:
  level: "info"
  format: "json"
  output: "/var/log/the-key/app.log"
  audit_log: "/var/log/the-key/audit.log"
  encrypt_logs: false

security:
  allow_manual_rotation: true
  require_2fa_for_emergency: false
  enable_tamper_detection: false
  auto_destroy_on_panic: true
  enable_memory_encryption: true
EOF

echo -e "${GREEN}✓ The Key config created${NC}"

# Create Gate 1 config
echo -e "${BLUE}Creating Gate 1 configuration...${NC}"
cat > configs/gate-1.yaml <<EOF
gate_id: "$GATE1_ID"
name: "Gate 1"

keypair:
  private: "$GATE1_PRIVATE"
  public: "$GATE1_PUBLIC"
  encryption_private: "$GATE1_ENC_KEY"
  encryption_public: "$GATE1_ENC_KEY"

the_key_public_key: "$THE_KEY_PUBLIC"

tor:
  socks_port: 9050
  control_port: 9051
  data_directory: "/var/lib/tor-gate"
  use_bridges: false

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
  format: "json"
  output: "/var/log/the-gate/app.log"

security:
  deny_list: []
  require_rotation_signature: true
  max_failed_auth_attempts: 5
  ban_duration_minutes: 30
  enable_memory_encryption: true

compression:
  enabled: true
  algorithm: "zstd"
  level: 3
EOF

echo -e "${GREEN}✓ Gate 1 config created${NC}"

# Create Gate 2 config (similar to Gate 1 but different ID/keys)
echo -e "${BLUE}Creating Gate 2 configuration...${NC}"
cat > configs/gate-2.yaml <<EOF
gate_id: "$GATE2_ID"
name: "Gate 2"

keypair:
  private: "$GATE2_PRIVATE"
  public: "$GATE2_PUBLIC"
  encryption_private: "$GATE2_ENC_KEY"
  encryption_public: "$GATE2_ENC_KEY"

the_key_public_key: "$THE_KEY_PUBLIC"

tor:
  socks_port: 9050
  control_port: 9051
  data_directory: "/var/lib/tor-gate"
  use_bridges: false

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
  format: "json"
  output: "/var/log/the-gate/app.log"

security:
  deny_list: []
  require_rotation_signature: true
  max_failed_auth_attempts: 5
  ban_duration_minutes: 30
  enable_memory_encryption: true

compression:
  enabled: true
  algorithm: "zstd"
  level: 3
EOF

echo -e "${GREEN}✓ Gate 2 config created${NC}"

# Create Way 1 config
echo -e "${BLUE}Creating Way 1 configuration...${NC}"
cat > configs/way-1.yaml <<EOF
way_id: "$WAY1_ID"
name: "Way 1"

keypair:
  private: "$WAY1_PRIVATE"
  public: "$WAY1_PUBLIC"

authorized_keys:
  the_key: "$THE_KEY_PUBLIC"

tor:
  socks_port: 9050
  control_port: 9051
  data_directory: "/var/lib/tor-way"
  use_bridges: false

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
  - name: "test-service"
    type: "docker"
    start_command: "docker start test-service"
    stop_command: "docker stop test-service"
    status_command: "docker ps -f name=test-service -q"

emergency:
  panic_shutdown_delay_seconds: 0
  auto_restart_on_restore: true

monitoring:
  health_check_port: 9091

logging:
  level: "info"
  format: "json"
  output: "/var/log/the-way/app.log"
  audit_log: "/var/log/the-way/audit.log"

security:
  enable_memory_encryption: true

compression:
  enabled: true
  algorithm: "zstd"
  level: 3
EOF

echo -e "${GREEN}✓ Way 1 config created${NC}"

echo ""
echo -e "${GREEN}=== Setup Complete! ===${NC}"
echo ""
echo -e "${YELLOW}Configuration files created:${NC}"
echo "  - configs/the-key.yaml"
echo "  - configs/gate-1.yaml"
echo "  - configs/gate-2.yaml"
echo "  - configs/way-1.yaml"
echo ""
echo -e "${YELLOW}Next steps:${NC}"
echo "  1. Review configurations in ./configs/"
echo "  2. Start the system: ${BLUE}docker-compose up -d${NC}"
echo "  3. View logs: ${BLUE}docker-compose logs -f${NC}"
echo "  4. Stop the system: ${BLUE}docker-compose down${NC}"
echo ""
echo -e "${YELLOW}Component IDs:${NC}"
echo "  The Key:  Master device"
echo "  Gate 1:   $GATE1_ID"
echo "  Gate 2:   $GATE2_ID"
echo "  Way 1:    $WAY1_ID"
echo ""
