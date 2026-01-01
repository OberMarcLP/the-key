# The Key - Docker Deployment

This directory contains Docker configurations for deploying The Key system.

## Quick Start

### 1. Prerequisites

- Docker Engine 20.10+
- Docker Compose 2.0+
- Go 1.21+ (for key generation)
- macOS, Linux, or Windows with WSL2

### 2. One-Command Setup

From the project root directory:

```bash
# Run the setup script to generate keys and configs
./scripts/setup.sh

# Build and start all containers
docker-compose up -d

# View logs
docker-compose logs -f
```

### 3. Verify System is Running

```bash
# Check container status
docker-compose ps

# Check The Key logs
docker-compose logs the-key

# Check Gate logs
docker-compose logs gate-1 gate-2

# Check Way logs
docker-compose logs way-1

# Check test service status
docker ps -f name=test-service
```

## Architecture

The system consists of 3 main components:

```
┌─────────────┐
│  The Key    │  Sends heartbeats every 10 seconds
└──────┬──────┘
       │
       ├──────────────────────┐
       │                      │
       ▼                      ▼
┌─────────────┐        ┌─────────────┐
│   Gate 1    │        │   Gate 2    │  Relay servers
└──────┬──────┘        └──────┬──────┘  Verify signatures
       │                      │         Forward to Ways
       └──────────┬───────────┘
                  │
                  ▼
           ┌─────────────┐
           │    Way 1    │  Manages services
           └──────┬──────┘  based on heartbeat
                  │
                  ▼
           ┌─────────────┐
           │ Test Service│  nginx container
           └─────────────┘  (starts/stops based on heartbeat)
```

## Components

### The Key
- **Container:** `the-key`
- **Purpose:** Sends encrypted heartbeats to Gates
- **Config:** `configs/the-key.yaml`
- **Logs:** `logs/the-key/`

### The Gate (2 instances for redundancy)
- **Containers:** `gate-1`, `gate-2`
- **Purpose:** Relay and verify heartbeats
- **Ports:**
  - Gate 1: 8001 (server), 9090 (metrics)
  - Gate 2: 8002 (server), 9091 (metrics)
- **Configs:** `configs/gate-1.yaml`, `configs/gate-2.yaml`
- **Logs:** `logs/gate-1/`, `logs/gate-2/`

### The Way
- **Container:** `way-1`
- **Purpose:** Manage services based on heartbeat
- **Ports:** 9001 (server), 9092 (health check)
- **Config:** `configs/way-1.yaml`
- **Logs:** `logs/way-1/`
- **Access:** Needs `/var/run/docker.sock` to control services

### Test Service
- **Container:** `test-service`
- **Purpose:** Example service managed by The Way
- **Image:** nginx:alpine
- **Behavior:** Starts/stops based on heartbeat status

## Configuration

All configuration files are in `configs/` directory. The setup script automatically generates them with proper keys.

### Manual Configuration

If you need to manually edit configs:

1. **Generate keys:**
   ```bash
   make keygen
   ```

2. **Edit configuration files:**
   - `configs/the-key.yaml` - Master configuration
   - `configs/gate-{1,2}.yaml` - Gate configurations
   - `configs/way-1.yaml` - Way configuration

3. **Important:** Ensure public keys match:
   - Gates must have The Key's public key
   - Ways must have The Key's public key in authorized_keys
   - The Key must list all Gates and Ways

## Commands

### Start System
```bash
docker-compose up -d
```

### Stop System
```bash
docker-compose down
```

### Restart a Component
```bash
docker-compose restart the-key
docker-compose restart gate-1
docker-compose restart way-1
```

### View Logs
```bash
# All logs
docker-compose logs -f

# Specific component
docker-compose logs -f the-key
docker-compose logs -f gate-1
docker-compose logs -f way-1

# Last 100 lines
docker-compose logs --tail=100 the-key
```

### Rebuild Containers
```bash
# Rebuild all
docker-compose build

# Rebuild specific component
docker-compose build the-key
docker-compose build the-gate
docker-compose build the-way
```

### Execute Commands in Container
```bash
# Access The Key container
docker-compose exec the-key sh

# Check The Way config
docker-compose exec way-1 cat /app/config.yaml

# View Gate status
docker-compose exec gate-1 ps aux
```

## Testing the Dead Man's Switch

### Test Normal Operation

1. Start the system:
   ```bash
   docker-compose up -d
   ```

2. Verify test-service is running:
   ```bash
   docker ps -f name=test-service
   ```

3. Check logs to see heartbeats flowing:
   ```bash
   docker-compose logs -f | grep -i heartbeat
   ```

### Test Heartbeat Timeout

1. Stop The Key to simulate failure:
   ```bash
   docker-compose stop the-key
   ```

2. Watch Way logs - after 30 seconds, services should stop:
   ```bash
   docker-compose logs -f way-1
   ```

3. Verify test-service stopped:
   ```bash
   docker ps -f name=test-service
   # Should show as stopped
   ```

4. Restart The Key:
   ```bash
   docker-compose start the-key
   ```

5. Watch services automatically restart:
   ```bash
   docker-compose logs -f way-1
   docker ps -f name=test-service
   ```

### Test Emergency Commands

The Key has emergency command capabilities (not yet exposed via CLI, but implemented):

- **PANIC** - Immediate shutdown of all services
- **FREEZE** - Pause operations
- **RESTORE** - Resume operations
- **REVOKE** - Remove specific Gate

## Monitoring

### Prometheus Metrics

Gates expose Prometheus metrics:

```bash
# Gate 1 metrics
curl http://localhost:9090/metrics

# Gate 2 metrics
curl http://localhost:9091/metrics
```

### Health Checks

All containers have health checks:

```bash
# View health status
docker-compose ps

# Inspect health check details
docker inspect gate-1 | jq '.[0].State.Health'
```

## Troubleshooting

### The Key not sending heartbeats

```bash
# Check logs
docker-compose logs the-key

# Verify config
docker-compose exec the-key cat /app/config.yaml

# Check if Gates are reachable
docker-compose exec the-key ping gate-1
```

### Gate not receiving heartbeats

```bash
# Check logs
docker-compose logs gate-1

# Verify The Key public key matches
docker-compose exec gate-1 cat /app/config.yaml | grep the_key_public_key

# Check network connectivity
docker-compose exec gate-1 netstat -tuln
```

### Way not managing services

```bash
# Check logs
docker-compose logs way-1

# Verify Docker socket access
docker-compose exec way-1 docker ps

# Check heartbeat timeout
docker-compose logs way-1 | grep -i timeout
```

### Services not starting/stopping

```bash
# Check Way config
docker-compose exec way-1 cat /app/config.yaml

# Test service commands manually
docker start test-service
docker stop test-service

# Check Docker daemon
docker info
```

## Security Notes

1. **Keys:** All private keys are generated uniquely per setup
2. **Signatures:** All heartbeats and commands are Ed25519 signed
3. **Tor:** Currently using local names, production should use .onion addresses
4. **Logs:** Contains sensitive information, ensure proper permissions
5. **Docker Socket:** The Way needs Docker socket access (security consideration)

## Production Deployment

For production use:

1. **Use Tor hidden services:**
   - Configure actual .onion addresses for Gates and Ways
   - Set up Tor properly in containers

2. **Secure logs:**
   - Enable log encryption (`encrypt_logs: true`)
   - Set up log rotation
   - Secure log directory permissions

3. **Harden Docker:**
   - Run containers as non-root (already done)
   - Use read-only filesystems where possible
   - Limit container resources

4. **Monitor:**
   - Set up Prometheus + Grafana
   - Configure alerts for missed heartbeats
   - Monitor container health

5. **Backup:**
   - Regular config backups
   - Secure key storage (HSM for production)
   - Document recovery procedures

## Cleanup

To completely remove the system:

```bash
# Stop and remove containers
docker-compose down

# Remove volumes
docker-compose down -v

# Remove generated configs
rm -rf configs/*.yaml logs/*

# Remove Docker images
docker images | grep the-key | awk '{print $3}' | xargs docker rmi
```

## Support

For issues or questions:
- Check logs: `docker-compose logs`
- Review configs: `configs/`
- Run tests: `make test`
- Validate configs: `./bin/the-key -validate`, etc.
