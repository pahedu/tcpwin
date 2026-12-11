BINARY     := tcpwin
BIN_DIR    := bin
PKG        := ./cmd/tcpwin
IMAGE_NAME ?= tcpwin

VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS    := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(BUILD_DATE)

.PHONY: all generate build build-all test docker clean help

all: build

help: ## Show available make targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

generate: ## Compile eBPF CO-RE objects (amd64 & arm64) and Go bindings
	go generate ./...

build: generate ## Build static binary for current host architecture
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) $(PKG)

build-all: generate ## Cross-build static Linux binaries for amd64 and arm64
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY)-linux-amd64 $(PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY)-linux-arm64 $(PKG)
	cd $(BIN_DIR) && sha256sum $(BINARY)-linux-amd64 $(BINARY)-linux-arm64 > SHA256SUMS

test: generate ## Run Go unit tests
	go test -v ./...

docker: ## Build Docker container image
	docker build \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		-t $(IMAGE_NAME):$(VERSION) \
		-t $(IMAGE_NAME):latest .

clean: ## Remove built binaries and generated bpf2go artifacts
	rm -rf $(BIN_DIR)
	rm -f internal/tracer/tcpwin_*_bpfel.go internal/tracer/tcpwin_*_bpfel.o \
	      internal/tracer/tcpwin_*_bpfeb.go internal/tracer/tcpwin_*_bpfeb.o
