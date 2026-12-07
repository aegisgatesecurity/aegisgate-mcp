# =========================================================================
# AegisGate MCP — Makefile
# Common build, test, and deployment tasks.
# =========================================================================

# Pure Go build (deterministic detection only — ML withdrawn 2026-11-23,
# vendored ONNX Runtime and cgo bindings removed 2026-12-07).
CGO ?= 0

VERSION ?= 1.5.0
LDFLAGS := -s -w -X github.com/aegisgatesecurity/aegisgate-mcp.Version=$(VERSION)

.PHONY: build test vet fmt race docker pentest clean help

## build: Build the MCP server binary (pure Go, static)
build:
	CGO_ENABLED=$(CGO) go build -ldflags="$(LDFLAGS)" -o mcp-server ./cmd/mcp-server

## test: Run the test suite
test:
	CGO_ENABLED=0 go test -count=1 -timeout 120s ./...

## vet: Run go vet
vet:
	CGO_ENABLED=0 go vet ./...

## fmt: Format all Go files
fmt:
	gofmt -w .
	gofmt -l .  # Verify clean

## race: Run race detector (requires a C toolchain)
race:
	CGO_ENABLED=1 go test -race -count=1 -timeout 180s ./...

## docker: Build Docker image (distroless, ~10 MB)
docker:
	docker build -t aegisgate-mcp:latest .

## pentest: Run Docker pentest suite (7 security tests)
pentest:
	docker compose --profile pentest up -d
	@echo "Waiting for containers to start..."
	sleep 5
	docker exec mcp-pentest bash -c "cd /audit/scripts && bash run_pentest.sh"
	docker compose --profile pentest down -v

## clean: Remove build artifacts
clean:
	rm -f mcp-server cover.out cover.html

## help: Show this help
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## //' | column -t -s ': '