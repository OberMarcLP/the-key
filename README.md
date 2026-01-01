# The Key

**Version:** 2.0 (MVP Phase 1 - In Development)

A highly secure, distributed dead-man's switch system designed to control remote servers through encrypted, authenticated heartbeat signals routed via the Tor network.

## Quick Start (Docker)

```bash
# 1. Generate keys and configs
./scripts/setup.sh

# 2. Start the system
docker-compose up -d

# 3. View logs
docker-compose logs -f

# 4. Stop the system
docker-compose down
```

For detailed Docker deployment instructions, see `docker/README.md`.

## Testing the System

Once running, you can verify the system is working:

```bash
# Check all containers are running
docker-compose ps

# View The Key heartbeat logs
docker-compose logs -f the-key

# View Gate logs
docker-compose logs -f gate-1

# View Way logs
docker-compose logs -f way-1

# Test the dead man's switch
docker-compose stop the-key
# Wait 30 seconds - Way should stop the test-service
docker ps -f name=test-service
```

## Components

- **The Key**: Device that holds cryptographic keys and sends authenticated heartbeats
- **The Gate**: Relay servers that receive and validate heartbeats, forward control signals
- **The Way**: Target servers (VPS/physical) that control actual services based on Gate signals

## Architecture

All communication is:
- ✅ Encrypted via TLS 1.3 + mTLS
- ✅ Routed through Tor (hidden services)
- ✅ Authenticated with Ed25519 signatures
- ✅ Compressed with zstd
- ✅ Protected with memory encryption

## Security Features

- **UUID-based identification** (cryptographically random)
- **Hourly rotation** of Gate-to-Way assignments
- **Byzantine fault tolerance** (2-4 Gates per Way)
- **Dead man's switch** (30-second timeout)
- **Encrypted audit logs** (tamper-evident)
- **Memory encryption** (XOR + mlock)
- **Zero-knowledge proofs** (planned)

## Development Status

**Phase 1 (MVP)**: ✅ Core Features Complete
- [x] Project structure
- [x] Core crypto module (Ed25519, AES-256-GCM)
- [x] UUID generation (v4)
- [x] Protobuf protocol
- [x] Memory encryption (XOR + mlock)
- [x] Compression (zstd)
- [x] The Key application
- [x] The Gate server
- [x] The Way controller
- [x] Docker setup
- [ ] Tor integration (placeholder .onion addresses)
- [ ] Dashboard (planned)

## Documentation

See `PROJECT_OVERVIEW.md` for detailed architecture and roadmap.

## License

MIT (see LICENSE)
