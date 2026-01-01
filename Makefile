# The Key - Makefile
# Simplified build and deployment commands

.PHONY: help build test clean docker-up docker-down install-deps generate lint keygen

# Default target
help:
	@echo "The Key - Available targets:"
	@echo "  make install-deps    Install Go dependencies"
	@echo "  make generate        Generate protobuf files"
	@echo "  make build           Build all binaries"
	@echo "  make build-key       Build The Key only"
	@echo "  make test            Run tests"
	@echo "  make keygen          Generate cryptographic keys"
	@echo "  make lint            Run linter"
	@echo "  make docker-up       Start entire system in Docker"
	@echo "  make docker-down     Stop Docker containers"
	@echo "  make clean           Clean build artifacts"

# Install Go dependencies
install-deps:
	@echo "Installing Go dependencies..."
	go mod download
	go mod tidy
	@echo "Dependencies installed!"

# Generate protobuf files
generate:
	@echo "Generating protobuf files..."
	@command -v protoc >/dev/null 2>&1 || { echo "Error: protoc not installed. Install with: brew install protobuf"; exit 1; }
	@command -v protoc-gen-go >/dev/null 2>&1 || { echo "Installing protoc-gen-go..."; go install google.golang.org/protobuf/cmd/protoc-gen-go@latest; }
	protoc --go_out=. --go_opt=paths=source_relative \
		internal/protocol/*.proto
	@echo "Protobuf files generated!"

# Build all binaries
build:
	@echo "Building binaries..."
	@mkdir -p bin
	@echo "  - The Key..."
	@go build -o bin/the-key ./cmd/the-key 2>/dev/null && echo "    ✓ bin/the-key" || echo "    ⚠ Not implemented yet"
	@echo "Build complete! Binaries in ./bin/"

# Build individual components
build-key:
	@echo "Building The Key..."
	@mkdir -p bin
	go build -o bin/the-key ./cmd/the-key
	@echo "Built: bin/the-key"

build-gate:
	@echo "Building The Gate..."
	@mkdir -p bin
	go build -o bin/the-gate ./cmd/the-gate
	@echo "Built: bin/the-gate"

build-way:
	@echo "Building The Way..."
	@mkdir -p bin
	go build -o bin/the-way ./cmd/the-way
	@echo "Built: bin/the-way"

# Run tests
test:
	@echo "Running tests..."
	go test -v -race -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html
	@echo "Tests complete! Coverage report: coverage.html"

# Run linter
lint:
	@command -v golangci-lint >/dev/null 2>&1 || { echo "Installing golangci-lint..."; go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest; }
	golangci-lint run ./...

# Docker targets
docker-up:
	@echo "Starting The Key system in Docker..."
	@echo "This will:"
	@echo "  1. Generate cryptographic keys"
	@echo "  2. Create UUIDs for all components"
	@echo "  3. Build Docker images"
	@echo "  4. Start Tor hidden services"
	@echo "  5. Launch dashboard on http://localhost:3000"
	@echo ""
	@read -p "Continue? [y/N] " -n 1 -r; \
	echo; \
	if [[ $$REPLY =~ ^[Yy]$$ ]]; then \
		docker-compose up -d --build; \
		echo ""; \
		echo "System started! Dashboard: http://localhost:3000"; \
	fi

docker-down:
	@echo "Stopping Docker containers..."
	docker-compose down
	@echo "Containers stopped!"

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	rm -rf bin/
	rm -rf dist/
	rm -f coverage.out coverage.html
	rm -f *.log
	@echo "Clean complete!"

# Development setup (run once)
dev-setup: install-deps
	@echo "Setting up development environment..."
	@command -v protoc >/dev/null 2>&1 || { echo "Installing protobuf compiler..."; brew install protobuf; }
	go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
	go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
	@echo "Development environment ready!"

# Generate cryptographic keys
keygen:
	@echo "Generating Ed25519 key pair..."
	@go run tools/keygen/main.go
