# =========================================================================
# AegisGate MCP — Standalone Docker Image (Distroless / CVE-free)
# Zero external dependencies. Air-gapped capable. Multi-stage build.
#
# Neural ML detection was WITHDRAWN 2026-11-23 (see docs/ML-WITHDRAWN.md):
# the vendored CharCNN-BiLSTM model, the vendored ONNX Runtime shared
# library, and the onnxruntime_go cgo bindings were removed from the
# repository (2026-12-07 excision). The build is pure Go (CGO_ENABLED=0)
# and runs deterministic detection only. All remaining dependencies are
# vendored under internal/ (golang.org/x/text at internal/textnorm/).
#
# Build:  docker build -t aegisgate-mcp:latest .
# Run:    docker run -p 8081:8081 aegisgate-mcp:latest
#
# Runtime base:
#   gcr.io/distroless/static-debian12:nonroot
#     - TRUE distroless — no shell, no package manager, no OS libraries
#     - Pure static Go binary, only CA certs + /tmp + nonroot user
#     - ~10 MB total image size
# =========================================================================

# --- Build stage ---
FROM golang:1.27.5-bookworm AS builder

WORKDIR /build

# Copy module files first for layer caching
COPY go.mod ./

# Copy source (includes vendored internal/)
COPY . .

# Pure static Go build — no CGO, no native libraries.
ARG VERSION=1.8.1
RUN CGO_ENABLED=0 go build \
    -ldflags="-s -w -X github.com/aegisgatesecurity/aegisgate-mcp.Version=${VERSION}" \
    -o /mcp-server \
    ./cmd/mcp-server

# --- Runtime stage: true distroless ---
# gcr.io/distroless/static-debian12:nonroot includes only:
#   - CA certificates
#   - nonroot user (UID 65532)
#   - /tmp
# Pure static binary — no shared libraries, no glibc, no shell, zero CVE surface.
FROM gcr.io/distroless/static-debian12:nonroot

# Copy binary from build stage (static, no .so needed)
COPY --from=builder /mcp-server /app/mcp-server

# Server configuration
ENV MCP_SERVER_ADDR=:8081
ENV MCP_AUDIT_LOG=/tmp/mcp-audit/audit.json
ENV MCP_HEALTH_ADDR=:8082

WORKDIR /app

EXPOSE 8081 8082

# MCP Registry annotation (for ownership verification)
LABEL io.modelcontextprotocol.server.name="io.github.aegisgatesecurity/aegisgate-mcp"

USER nonroot:nonroot

# Health check uses the binary itself — no wget/curl needed.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/mcp-server", "--health-check"]

ENTRYPOINT ["/app/mcp-server"]
CMD ["--addr", ":8081"]
