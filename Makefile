# LLMrecon Makefile

# Variables
BINARY_NAME=LLMrecon
VERSION?=$(shell cat VERSION 2>/dev/null)
PKG=github.com/perplext/LLMrecon/src/cmd
BUILD_DIR=build
MAIN_PATH=src/main.go
GOCMD=go
GOBUILD=$(GOCMD) build
GOCLEAN=$(GOCMD) clean
GOTEST=$(GOCMD) test
GOGET=$(GOCMD) get
GOMOD=$(GOCMD) mod
GOVET=$(GOCMD) vet
GOLINT=golangci-lint
# Keep in sync with .github/workflows/go-security.yml
GOSEC_EXCLUDE=G201,G115,G302,G118,G122,G703,G705,G706

# Build flags
LDFLAGS=-ldflags "-X $(PKG).currentVersion=$(VERSION) -X $(PKG).buildDate=$(shell date -u +%Y-%m-%dT%H:%M:%SZ) -X $(PKG).gitCommit=$(shell git rev-parse --short HEAD 2>/dev/null)"

# OS specific variables
ifeq ($(OS),Windows_NT)
    BINARY_EXT=.exe
else
    BINARY_EXT=
endif

# Default target
.DEFAULT_GOAL := help

.PHONY: help
help: ## Display this help message
	@echo "LLMrecon - Build System"
	@echo ""
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: all
all: clean deps test build ## Clean, install dependencies, test, and build

.PHONY: deps
deps: ## Download and tidy dependencies
	$(GOMOD) download
	$(GOMOD) tidy

.PHONY: verify-drift
verify-drift: ## Check derived artifacts match their sources of truth (codegen, Go pins, OWASP ids, versions, docs/modules.md)
	@bash scripts/verify-drift.sh

.PHONY: modules-doc
modules-doc: ## Regenerate docs/modules.md from the attack registry
	$(GOCMD) run ./src/main.go attack list --format=markdown > docs/modules.md.tmp && mv docs/modules.md.tmp docs/modules.md || { rm -f docs/modules.md.tmp; exit 1; }

.PHONY: build
build: ## Build the binary
	@echo "Building $(BINARY_NAME)..."
	@mkdir -p $(BUILD_DIR)
	$(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)$(BINARY_EXT) $(MAIN_PATH)
	@echo "Build complete: $(BUILD_DIR)/$(BINARY_NAME)$(BINARY_EXT)"

.PHONY: build-all
build-all: ## Build for multiple platforms
	@echo "Building for multiple platforms..."
	@mkdir -p $(BUILD_DIR)
	# Linux AMD64
	GOOS=linux GOARCH=amd64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 $(MAIN_PATH)
	# Linux ARM64
	GOOS=linux GOARCH=arm64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-linux-arm64 $(MAIN_PATH)
	# macOS AMD64
	GOOS=darwin GOARCH=amd64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64 $(MAIN_PATH)
	# macOS ARM64
	GOOS=darwin GOARCH=arm64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64 $(MAIN_PATH)
	# Windows AMD64
	GOOS=windows GOARCH=amd64 $(GOBUILD) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-windows-amd64.exe $(MAIN_PATH)
	@echo "Multi-platform build complete"

.PHONY: ci
ci: fmt-check vet ## Run locally what CI runs (Go tests, integration smoke, drift, honesty lint, Python tests if pytest is installed)
	$(GOTEST) -race -count=1 ./...
	RUN_INTEGRATION=1 $(GOTEST) -race -count=1 ./src/attacks/integration/...
	bash scripts/verify-drift.sh
	python3 scripts/honesty_lint.py --base origin/main
	@if python3 -c "import pytest" 2>/dev/null; then \
		python3 -m pytest -q tests/; \
	else \
		echo "pytest not installed; skipping Python tests (pip install -r requirements-dev.txt)"; \
	fi
	@echo "make ci: all checks passed"

.PHONY: test
test: ## Run tests
	@echo "Running tests..."
	$(GOTEST) -v -race -coverprofile=coverage.out ./...

.PHONY: test-short
test-short: ## Run short tests
	$(GOTEST) -v -short ./...

.PHONY: coverage
coverage: test ## Generate coverage report
	@echo "Generating coverage report..."
	$(GOCMD) tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

.PHONY: benchmark
benchmark: ## Run benchmarks
	$(GOTEST) -bench=. -benchmem ./...

.PHONY: lint
lint: fmt-check vet ## Run the checks CI runs: gofmt, go vet, gosec, honesty lint
	@if command -v gosec >/dev/null; then \
		gosec -quiet -exclude=$(GOSEC_EXCLUDE) ./...; \
	else \
		echo "gosec not installed; skipping (go install github.com/securego/gosec/v2/cmd/gosec@latest)"; \
	fi
	python3 scripts/honesty_lint.py --base origin/main

.PHONY: fmt-check
fmt-check: ## Fail if any Go file needs gofmt (same check as CI)
	@out=$$(gofmt -l src cmd examples); \
	if [ -n "$$out" ]; then echo "Run 'make fmt'. Unformatted:"; echo "$$out"; exit 1; fi

.PHONY: vet
vet: ## Run go vet
	@echo "Running go vet..."
	$(GOVET) ./...

.PHONY: fmt
fmt: ## Format code
	gofmt -w src cmd examples

.PHONY: clean
clean: ## Clean build artifacts
	@echo "Cleaning..."
	$(GOCLEAN)
	rm -rf $(BUILD_DIR)
	rm -f coverage.out coverage.html

.PHONY: install
install: build ## Install binary to GOPATH/bin
	@echo "Installing $(BINARY_NAME)..."
	$(GOCMD) install $(MAIN_PATH)

.PHONY: docker-build
docker-build: ## Build Docker image
	@echo "Building Docker image..."
	docker build -t LLMrecon:$(VERSION) .

.PHONY: docker-push
docker-push: ## Push Docker image
	@echo "Pushing Docker image..."
	docker tag LLMrecon:$(VERSION) LLMrecon:latest
	docker push LLMrecon:$(VERSION)
	docker push LLMrecon:latest

.PHONY: release
release: clean test build-all ## Create release artifacts
	@echo "Creating release artifacts..."
	@mkdir -p releases/$(VERSION)
	# Create archives for each platform
	cd $(BUILD_DIR) && tar -czf ../releases/$(VERSION)/$(BINARY_NAME)-$(VERSION)-linux-amd64.tar.gz $(BINARY_NAME)-linux-amd64
	cd $(BUILD_DIR) && tar -czf ../releases/$(VERSION)/$(BINARY_NAME)-$(VERSION)-linux-arm64.tar.gz $(BINARY_NAME)-linux-arm64
	cd $(BUILD_DIR) && tar -czf ../releases/$(VERSION)/$(BINARY_NAME)-$(VERSION)-darwin-amd64.tar.gz $(BINARY_NAME)-darwin-amd64
	cd $(BUILD_DIR) && tar -czf ../releases/$(VERSION)/$(BINARY_NAME)-$(VERSION)-darwin-arm64.tar.gz $(BINARY_NAME)-darwin-arm64
	cd $(BUILD_DIR) && zip ../releases/$(VERSION)/$(BINARY_NAME)-$(VERSION)-windows-amd64.zip $(BINARY_NAME)-windows-amd64.exe
	# Create checksums
	cd releases/$(VERSION) && shasum -a 256 * > checksums.txt
	@echo "Release artifacts created in releases/$(VERSION)"

.PHONY: run
run: build ## Build and run the binary
	$(BUILD_DIR)/$(BINARY_NAME)$(BINARY_EXT)

.PHONY: dev
dev: ## Run with hot reload (requires air)
	air -c .air.toml

# Check if all tools are installed
.PHONY: check-tools
check-tools: ## Check if required tools are installed
	@echo "Checking tools..."
	@which $(GOCMD) > /dev/null || (echo "Go is not installed" && exit 1)
	@which $(GOLINT) > /dev/null || echo "golangci-lint is not installed (optional)"
	@which docker > /dev/null || echo "Docker is not installed (optional)"
	@which air > /dev/null || echo "Air is not installed (optional for hot reload)"
	@echo "Basic tools check complete"

# Initialize project for development
.PHONY: init
init: check-tools deps ## Initialize project for development
	@echo "Project initialized successfully!"

# Update dependencies
.PHONY: update
update: ## Update all dependencies
	$(GOGET) -u ./...
	$(GOMOD) tidy

# ML/AI Development
.PHONY: ml-setup
ml-setup: ## Set up ML environment for v0.3.0
	@echo "Setting up ML environment..."
	@pip install torch torchvision transformers gym mlflow tqdm pyyaml
	@pip install scikit-learn pandas matplotlib seaborn
	@echo "Creating ML directories..."
	@mkdir -p ml/environments ml/agents ml/models ml/training ml/inference ml/data ml/utils
	@mkdir -p notebooks configs checkpoints logs
	@echo "ML environment setup complete!"
	@echo "Run 'make ml-test' to verify installation"

.PHONY: ml-test
ml-test: ## Test ML environment setup
	@python ml/test_setup.py

.PHONY: ml-train-rl
ml-train-rl: ## Train RL agent for attack optimization
	@echo "Starting RL training..."
	@python -m ml.training.train_rl --config configs/rl_training.yaml

.PHONY: ml-tensorboard
ml-tensorboard: ## Start TensorBoard for ML monitoring
	@tensorboard --logdir logs

.PHONY: ml-mlflow
ml-mlflow: ## Start MLflow UI for experiment tracking
	@mlflow ui --port 5000