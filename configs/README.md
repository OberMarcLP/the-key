# Configuration Files

This directory contains configuration files for The Key system components.

## Directory Structure

```
configs/
├── examples/           # Example configuration templates
│   ├── the-key.example.yaml
│   ├── the-gate.example.yaml
│   └── the-way.example.yaml
└── README.md
```

## Quick Start

### 1. Generate Keys

First, generate cryptographic keys for each component:

```bash
# Generate keys for The Key
make keygen

# Generate keys for a Gate
make keygen

# Generate keys for a Way
make keygen
```

Save each output to use in your configuration files.

### 2. Create Configuration Files

Copy the example files and fill in the required fields:

```bash
# Copy examples to working configs
cp configs/examples/the-key.example.yaml configs/the-key.yaml
cp configs/examples/the-gate.example.yaml configs/the-gate.yaml
cp configs/examples/the-way.example.yaml configs/the-way.yaml
```

### 3. Fill in Required Fields

Each configuration file has fields marked as `REQUIRED`. You must fill these in:

**The Key (`the-key.yaml`):**
- `master_key.private` - Master private key (128 hex chars)
- `master_key.public` - Master public key (64 hex chars)
- Configure at least one Gate and one Way

**The Gate (`the-gate.yaml`):**
- `gate_id` - UUID v4 (generate with `uuidgen` or online)
- `key_pair.private` - Gate's private key
- `key_pair.public` - Gate's public key
- `key_pair.encryption_private` - AES-256 key
- `key_pair.encryption_public` - AES-256 key
- `the_key_public_key` - Must match The Key's master public key

**The Way (`the-way.yaml`):**
- `way_id` - UUID v4
- `key_pair.private` - Way's private key
- `key_pair.public` - Way's public key
- `authorized_keys.the_key` - Must match The Key's master public key
- `services` - Configure your actual services

## Configuration Reference

### The Key

The Key is the master device that sends heartbeats to Gates.

**Key Settings:**
- `heartbeat.interval_seconds` - How often to send heartbeats (default: 10)
- `rotation.interval_seconds` - How often to rotate Gate assignments (default: 3600 = 1 hour)
- `rotation.min_gates_per_way` - Minimum Gates per Way (default: 2)
- `rotation.max_gates_per_way` - Maximum Gates per Way (default: 4)

**Important:**
- Keep the master private key secure
- Back it up in a safe location
- Never commit it to version control

### The Gate

Gates are relay servers that forward heartbeats from The Key to Ways.

**Key Settings:**
- `server.listen_port` - Port to listen on (default: 8001)
- `heartbeat.miss_threshold` - Alert after this many missed heartbeats (default: 3)
- `audit.enabled` - Enable audit logging (recommended: true)

**Security:**
- Gates validate signatures from The Key
- Gates encrypt communication to Ways
- Rate limiting prevents DoS attacks

### The Way

Ways are target servers that control your services based on heartbeats.

**Key Settings:**
- `heartbeat.timeout_seconds` - Shutdown services if no heartbeat (default: 30)
- `services` - List of services to manage

**Service Types:**
- `docker` - Docker containers (start/stop via docker CLI)
- `systemd` - Systemd services (start/stop via systemctl)
- `process` - Custom processes (start/stop via shell commands)

**Emergency Shutdown:**
- If heartbeat stops, services automatically shutdown after timeout
- Services can be configured to auto-restart when heartbeat resumes

## Validation

Validate your configuration before running:

```bash
# Validate The Key config
make validate-key-config

# Validate The Gate config
make validate-gate-config

# Validate The Way config
make validate-way-config
```

## Security Best Practices

1. **Key Management:**
   - Generate unique keys for each component
   - Never reuse keys across components
   - Store private keys securely (encrypted disk, HSM, etc.)

2. **File Permissions:**
   ```bash
   chmod 600 configs/the-key.yaml
   chmod 600 configs/the-gate.yaml
   chmod 600 configs/the-way.yaml
   ```

3. **Network Security:**
   - All communication goes through Tor
   - Use `.onion` addresses for all components
   - Never expose services directly to the internet

4. **Monitoring:**
   - Enable audit logging on Gates
   - Monitor Prometheus metrics
   - Set up health checks

## Environment-Specific Configs

For different environments, create separate config files:

```
configs/
├── development/
│   ├── the-key.yaml
│   ├── the-gate.yaml
│   └── the-way.yaml
├── production/
│   ├── the-key.yaml
│   ├── the-gate.yaml
│   └── the-way.yaml
└── examples/
    └── ...
```

## Troubleshooting

**"Invalid master public key"**
- Ensure the public key matches the private key
- Verify key format (64 hex characters)

**"Gate ID must be a valid UUID"**
- Generate UUID with `uuidgen` command
- Format: `xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx`

**"Onion address invalid"**
- v2 onion: 16 characters (a-z, 2-7) + `.onion`
- v3 onion: 56 characters (a-z, 2-7) + `.onion`

**"Heartbeat timeout too short"**
- Timeout must be > interval
- Recommended: timeout = 3x interval

## More Information

See the main README.md for:
- System architecture
- Deployment guides
- Development setup
- API documentation
