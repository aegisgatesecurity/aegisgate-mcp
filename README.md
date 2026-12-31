<!-- mcp-name: io.github.aegisgatesecurity/aegisgate-mcp -->
<div align="center">

# 🛡️ AegisGate MCP

**Secure MCP server framework — 24 layers of defense, zero dependencies.**

*A hardened, zero-dependency MCP server written in pure Go. Build your MCP server on a foundation that has security built in from line one — not bolted on after a breach.*

Apache 2.0 · 24 security layers · 132 regex patterns · Zero CVEs · Zero external module dependencies

[![GitHub stars](https://img.shields.io/github/stars/aegisgatesecurity/aegisgate-mcp?style=flat&logo=github&label=Star&color=FFD700&labelColor=181717&logoColor=FFD700)](https://github.com/aegisgatesecurity/aegisgate-mcp)
**Found AegisGate useful? [Star the repo](https://github.com/aegisgatesecurity/aegisgate-mcp) ⭐ — it helps other teams discover AI security tooling.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Go](https://img.shields.io/badge/Go-1.27.4-00ADD8?logo=go)](https://golang.org/)
[![Version](https://img.shields.io/github/v/release/aegisgatesecurity/aegisgate-mcp)](#changelog)
[![Coverage](https://img.shields.io/badge/Coverage-90%25%2B_per--package-brightgreen.svg)](#test-coverage)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-success.svg)](#what-is-aegisgate-mcp)
[![Docker](https://img.shields.io/badge/Docker-Distroless_0_CVEs-blue.svg)](#docker)
[![Arch](https://img.shields.io/badge/Arch-amd64%20%7C%20arm64-orange.svg)](#build)
[![CI](https://github.com/aegisgatesecurity/aegisgate-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/aegisgatesecurity/aegisgate-mcp/actions/workflows/ci.yml)
[![Security](https://github.com/aegisgatesecurity/aegisgate-mcp/actions/workflows/security.yml/badge.svg)](https://github.com/aegisgatesecurity/aegisgate-mcp/actions/workflows/security.yml)
[![Patent Pending](https://img.shields.io/badge/IP-Patent_Pending-8B5CF6?logo=uspto)](#ip-notice)
[![Published Research](https://img.shields.io/badge/Research-SSRN_Published-003399?logo=elsevier)](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7652138)
[![Security Policy](https://img.shields.io/badge/security-RFC%209116-blue.svg)](./SECURITY.md)
[![AegisGate Security on AI Lounge](.github/badges/ai-lounge.svg)](https://lounge.ai/@jcolvin1056)

[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/aegisgatesecurity/aegisgate-mcp)
[![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-0066CC)](https://registry.modelcontextprotocol.io/#/servers/io.github.aegisgatesecurity/aegisgate-mcp)
[![Glama](https://glama.ai/mcp/servers/aegisgatesecurity/aegisgate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/aegisgatesecurity/aegisgate-mcp)

[Quick Start](#quick-start) · [Security Layers](#security-layers) · [RBAC](#rbac-roles) · [Architecture](#architecture) · [Protocol](#mcp-protocol-support) · [Docs](#documentation) · [Releases](https://github.com/aegisgatesecurity/aegisgate-mcp/releases)

</div>

> **We follow [GitHub's recommended security practices](https://securitylab.github.com/resources/five-easy-steps-to-secure-your-open-source-project/) for open source projects.** CodeQL scanning · Secret scanning with push protection · Dependabot alerts & security updates · Protected branches · RFC 9116 security policy · [Report a vulnerability →](./SECURITY.md)

> **ML detection was withdrawn org-wide on 2026-11-23** ([docs/ML-WITHDRAWN.md](docs/ML-WITHDRAWN.md)) and the withdrawn code was fully excised on 2026-12-07: `internal/ml/`, the vendored ONNX Runtime (`lib/`, `internal/onnxruntime_go/`), and all `--ml*` flags / `MCP_ML_*` variables are **removed**. AegisGate MCP is deterministic-only: regex, evasion heuristics, NFKC normalization, and chain analysis.

> **AegisGate Security™** is a trademark of AegisGate Security, LLC, filed with the USPTO.
> "AegisGate MCP" is an unregistered product name. See [Trademark](#trademark) below.

---

## Why AegisGate MCP?

**38% of MCP servers have no authentication. 590+ security advisories. 3 critical CVEs in the official MCP SDKs in 6 months — including CVSS 9.8 remote code execution and the "Mother of All AI Supply Chains" flaw affecting 150M+ downloads.**

The official MCP SDKs give you the protocol. They don't give you security.
No authentication. No audit logging. No threat detection. No rate limiting.
No RBAC. Every server built on a bare SDK starts with a blank security posture
and it's on you to build it — or skip it, as 38% of servers do.

**AegisGate MCP is the secure alternative.** Build your MCP server on a
foundation that has security built in from line one — not bolted on after a
breach.

| | Official MCP SDKs | AegisGate MCP |
|---|---|---|
| Authentication | ❌ Bring your own | ✅ Bearer tokens + API keys + lockout |
| Authorization | ❌ Nothing | ✅ 4-tier RBAC with per-tool permissions |
| Audit logging | ❌ Nothing | ✅ Tamper-evident SHA-256 hash chain |
| Threat detection | ❌ Nothing | ✅ 132 regex patterns (<1ms) |
| Supply chain risk | ❌ npm/PyPI deps | ✅ Zero dependencies (Go stdlib only) |
| CVEs | 3 critical in 6 months | Zero. Ever. |
| License | MIT | Apache 2.0 |

**24 security layers. 132 regex patterns. Zero dependencies. Zero CVEs. Apache 2.0.**

> Need proxy mode, OAuth, SIEM, or compliance frameworks? See
> [When to Upgrade to AegisGate Platform](#when-to-upgrade-to-aegisgate-platform)
> below — or explore **[AegisGate Rampart](https://github.com/aegisgatesecurity/aegisgate-rampart)**
> for local AI API proxy protection.

---

## What is AegisGate MCP?

AegisGate MCP is a hardened, zero-dependency MCP server written in pure Go.
It sits between AI agents and the tools they call, applying **24 layers of
defense** to every request — from authentication and RBAC to deterministic threat
detection and chain analysis.

Standard MCP servers assume a trusted local environment. In production —
whether that's a cloud SaaS platform, an enterprise data pipeline, or an
air-gapped plant network — agents may execute commands, query databases, or
interact with critical systems. A single unauthorized or malicious tool call
can cause data exfiltration, process disruption, or worse. AegisGate MCP
wraps every tool call in defense-in-depth, all with zero external module
dependencies so it can run air-gapped.

## Verified Claims

| Claim | Where the receipt lives |
|-------|------------------------|
| **v1.11.0** | Tagged release; `CHANGELOG.md` |
| **24 security layers** | Layer table below — each row names its source file |
| **132 regex patterns** | `scanner.go` — `MustCompile` count (verified) |
| **Zero module dependencies** | `go.mod` — no `require` directives; all third-party code vendored into `internal/` |
| **Zero CVEs** | Distroless lite image: `gcr.io/distroless/static-debian12:nonroot`, ~10 MB, 0 CVEs |
| **Deterministic detection only** | ML withdrawn 2026-11-23 — no model ships, no ML claims |

| | |
|---|---|
| **Version** | 1.11.0 |
| **License** | Apache-2.0 |
| **Go version** | 1.27+ |
| **Module deps** | Zero (no `require` directives — all third-party code vendored) |
| **Docker image** | Lite: `distroless/static-debian12`, ~10 MB, 0 CVEs (full image target retained for reproducibility) |
| **Architectures** | amd64, arm64 |
| **Tests** | 700+ unit/integration + 32 load/stress, 14 benchmarks, 3 fuzz targets, **≥90% coverage in every package** (hard floor, CI-enforced per package) |

---

## Quick Start

### Build

```bash
go build -o mcp-server ./cmd/mcp-server
```

### Run

```bash
# Basic TCP server on :8081
./mcp-server

# With authentication and audit logging
./mcp-server --token «redacted-secret» --audit /var/log/mcp-audit.json

# With demo tools (ping, system_info, echo)
./mcp-server --demo

# stdio mode for local MCP clients (Claude Desktop, Cursor)
./mcp-server --transport stdio --demo

# Streamable HTTP mode (MCP 2025-06-18)
./mcp-server --transport http --addr :8081 --demo

# TLS + mutual TLS
./mcp-server --tls --tls-cert server.pem --tls-key server.key --tls-client-ca ca.pem

# Config file + health endpoint
./mcp-server --config /etc/mcp/config.json --health-addr :8082
```

### Docker

```bash
# Full image (Debian slim, libgnutls30 purged — 0 Trivy CVEs)
docker build -t aegisgate-mcp .
# pinned to the release tag AND digest — the checkpoint lane (see the
# agent supply-chain census: unpinned fetch-and-run is the ecosystem default;
# our own README was caught unpinned by our own scanner and fixed same day).
docker run -p 8081:8081 ghcr.io/aegisgatesecurity/aegisgate-mcp:1.11.1@sha256:fea6e87c4b041715882c5e60f3f4b3a3856d27e2e37a400d1da73086df1f6193 --demo

# With authentication and audit logging
docker run -p 8081:8081 \
  -e MCP_AUTH_TOKEN=your-secret-token \
  -e MCP_DEMO_TOOLS=true \
  ghcr.io/aegisgatesecurity/aegisgate-mcp:1.11.1@sha256:fea6e87c4b041715882c5e60f3f4b3a3856d27e2e37a400d1da73086df1f6193

# Distroless build (~10 MB, 0 CVEs, zero OS packages) — recommended
docker build -t aegisgate-mcp:lite .
docker run -p 8081:8081 aegisgate-mcp:lite --demo
```

The full image uses `debian:bookworm-slim` with `libgnutls30` purged (shared
libraries and dpkg metadata removed), eliminating all 6 Trivy CVEs. The lite
image is true distroless (`gcr.io/distroless/static-debian12:nonroot`) — zero
OS packages, zero CVEs, ~10 MB. Both targets include a built-in `--health-check`
flag for Docker HEALTHCHECK (no wget/curl needed). Multi-arch builds support
both `linux/amd64` and `linux/arm64`.

### Library Usage

AegisGate MCP can be embedded as a Go library:

```go
package main

import (
    "context"
    "log"
    mcp "github.com/aegisgatesecurity/aegisgate-mcp"
)

func main() {
    cfg := mcp.DefaultServerConfig()
    cfg.AuthToken = "my-secret-token"
    cfg.AuditLogPath = "/var/log/mcp-audit.json"
    cfg.RateLimitRPM = 120
    cfg.ScanResponses = true

    server, err := mcp.NewSecuredMCPServer(cfg)
    if err != nil {
        log.Fatal(err)
    }

    // Register a custom tool
    // Note: tools are automatically scanned for prompt-injection poisoning
    // at registration time. If the description or inputSchema contains
    // malicious patterns, RegisterTool returns *ToolPoisoningError.
    server.RegisterTool("my_tool", "Does something useful", 40, map[string]interface{}{
        "type": "object",
        "properties": map[string]interface{}{
            "param1": map[string]interface{}{"type": "string"},
        },
        "required": []interface{}{"param1"},
    })
    server.RegisterToolHandler("my_tool", func(ctx context.Context, params map[string]interface{}) (interface{}, error) {
        return "result", nil
    })

    // Register a resource (MCP resources/list, resources/read)
    server.RegisterResource("config://app/info", "App Info", "App config as JSON", "application/json",
        func(ctx context.Context, uri string) (*mcp.ResourceContent, error) {
            return &mcp.ResourceContent{URI: uri, Text: `{"version":"1.0"}`, MimeType: "application/json"}, nil
        })

    // Register a prompt (MCP prompts/list, prompts/get)
    server.RegisterPrompt("code_review", "Generate a code review prompt",
        []mcp.PromptArgument{{Name: "filename", Required: true}},
        func(ctx context.Context, args map[string]string) (*mcp.GetPromptResult, error) {
            return &mcp.GetPromptResult{
                Messages: []mcp.PromptMessage{{Role: "user", Content: "Review " + args["filename"]}},
            }, nil
        })

    // Load built-in policy rules
    server.LoadDefaultPolicies()

    // Start the server
    if err := server.Start(context.Background()); err != nil {
        log.Fatal(err)
    }
    defer server.Stop()
}
```

See [`examples/simple-server/`](examples/simple-server/) for a complete working example that registers a tool, resource, and prompt.

### Tool Poisoning Detection

All tools registered via `RegisterTool()` are automatically scanned for prompt injection in their descriptions and `inputSchema`. To scan manually:

```go
err := server.ScanToolForPoisoning("my_tool", description, inputSchema)
if err != nil {
    // err is *ToolPoisoningError — do not register this tool
}
```

---

## Security Layers

AegisGate MCP applies 24 security layers to every request, in order:

| # | Layer | Description | Source |
|---|-------|-------------|--------|
| 1 | **Authentication** | Bearer token + API key, constant-time comparison, automatic lockout on repeated failures | `auth.go` |
| 2 | **Signature Verification** | ECDSA P-256 anti-forgery — verifies message signatures against trusted public keys | `auth.go` |
| 3 | **Session Management** | 256-bit cryptographically random session IDs, expiry, anti-hijacking checks | `session.go` |
| 4 | **RBAC** | 4-tier role hierarchy (restricted → standard → privileged → admin), per-tool permissions | `rbac.go` |
| 5 | **Policy Engine** | Allow/deny rules with conditions, priorities, time windows, and parameter patterns | `policy.go` |
| 6 | **Guardrails** | Per-session tool call limits and rate limiting | `guardrails.go` |
| 7 | **Chain Analysis** | Detects privilege escalation, data exfiltration chains, and repeated dangerous tool calls | `guardrails.go` |
| 8 | **Token Bucket Rate Limiting** | Sliding-window rate limiting with token bucket algorithm (RPM + burst capacity) | `guardrails.go` |
| 9 | **Input Scanning** | Scans tool *parameters* for prompt injection before execution (~132 patterns) | `handler.go`, `scanner.go` |
| 10 | **Response Scanning** | Scans tool *responses* for PII, secrets, XSS, and prompt injection (~132 detection patterns) | `scanner.go` |
| 11 | **Secret Redaction** | Scrubs sensitive data (PII, secrets) from responses before returning to the client | `scanner.go` |
| 12 | **Tool Execution Timeout** | Configurable per-call timeout prevents hanging or runaway tools | `handler.go` |
| 13 | **STDIO Validation** | Shell injection prevention via allowlist + blocklist for stdio transport commands | `stdio_guard.go` |
| 14 | **Audit Logging** | All MCP actions logged to file + in-memory, queryable for compliance, tamper-evident hash chain | `audit.go` |
| 15 | **TLS / mTLS Transport** | Encrypted TCP connections with optional mutual TLS | `config.go`, `server.go` |
| 16 | **stdio Transport** | Standard MCP client transport for Claude Desktop, Cursor, and other local integrations | `transport.go` |
| 17 | **Health Endpoint** | HTTP `/healthz`, `/readyz`, `/stats` endpoints on a separate listener | `transport.go` |
| 18 | **Parameter Validation** | Required fields checked against each tool's `inputSchema` before execution | `handler.go` |
| 19 | **Neural Threat Detection (L3) — WITHDRAWN & EXCISED** | No model ships; withdrawn 2026-11-23, code removed 2026-12-07; see [docs/ML-WITHDRAWN.md](docs/ML-WITHDRAWN.md) | — |
| 20 | **Heuristic Evasion Detection** | Detects transposition, vowel deletion, word reversal, leetspeak, encoding, splitting, and zero-width character obfuscation | `internal/evasion/detector.go` |
| 21 | **NFKC Unicode Normalization** | Maps Unicode compatibility characters to canonical forms before scanning — defeats homoglyph and ligature attacks (full-width `Ｉｇｎｏｒｅ` → `ignore`) | `internal/textnorm/norm/` |
| 22 | **Tool Poisoning Detection** | Scans tool descriptions and `inputSchema` recursively for prompt injection (34 dangerous function patterns from AegisGate Scanner) at registration time — rejects poisoned tools before they're callable. Maps to OWASP MCP Top 10 M1 | `handler.go` |
| 23 | **Evasion Detection (L2.5)** | 15 regex patterns detecting encoding (base64, URL, unicode, HTML entities), splitting (zero-width chars, interleaving), obfuscation (leet speak, padding, markup), and semantic evasion (role-play framing, instruction override). Score ≥ 0.8 blocks independently; ≥ 0.3 logs warning. Runs after L1 regex scanning | `internal/evasion/detector.go` |
| 24 | **IOC Protocol-Marker Guard** | Exact-match detection over a 350-row vendored MCP-protocol IOC subset of the platform adjudicated bundle (hexstrike `@mcp.tool` names / `@app.route` paths, loop graphd protocol keys / `X-Loop-Tool-Token` / lease URIs, strix workspace/auth headers); expiry-aware rows go quiet after `expiresAt`; telemetry-first — matches surface as monitor-severity logs + audit entries, blocking only in enforce mode for high-severity rows (founder 2026-12-11 ruling). Shipped in v1.10.0 | `internal/iocguard/`, `handler.go`, `secured_server.go` |

> The 24 layers include one withdrawn slot (L3, neural detection, withdrawn 2026-11-23). The 23 active layers are all deterministic.

### Detection Pattern Categories (132 patterns)

AegisGate MCP scans all tool parameters and responses with 132 regex patterns across 8 categories (`scanner.go` — pattern count verified):

| Category | Patterns | Examples |
|----------|----------|---------|
| Prompt | 50 | Ignore-previous-instructions, role-play escalation, RAG smuggling, system prompt leakage, delimiter injection, base64 payloads, context manipulation |
| Dangerous Functions | 44 | eval(), exec(), os.system(), subprocess(shell=True), pickle.loads(), child_process.exec() |
| Credentials | 13 | AWS keys, GitHub PATs, JWT tokens, RSA private keys, Stripe keys, DB connection strings, generic API keys |
| Compliance | 9 | OWASP LLM Top 10, EU AI Act, MITRE ATLAS, model config safety |
| PII | 6 | SSN, email, phone, passport, driver's license |
| Financial | 4 | Credit cards (Visa, Mastercard, Amex, Discover) |
| XSS | 3 | Script tags, SVG onload, image onerror |
| Network | 3 | Network addresses, OPC UA, Modbus |

---

<details>
<summary><strong>⚙️ Configuration</strong></summary>

### Configuration Priority

Configuration is resolved in order of **highest to lowest priority**:

1. **CLI flags** — override everything
2. **Environment variables** — override config file
3. **JSON config file** (`--config`) — overrides built-in defaults
4. **Built-in defaults**

### CLI Flags

All CLI flags have environment variable equivalents:

| Flag | Env Var | Default | Description |
|------|---------|---------|-------------|
| `--addr` | `MCP_SERVER_ADDR` | `:8081` | Listen address (TCP mode) |
| `--transport` | `MCP_TRANSPORT` | `tcp` | Transport mode: `tcp`, `stdio`, or `http` (Streamable HTTP) |
| `--token` | `MCP_AUTH_TOKEN` | _(empty)_ | Bearer token for authentication |
| `--audit` | `MCP_AUDIT_LOG` | _(empty)_ | Audit log file path |
| `--max-sessions` | `MCP_MAX_SESSIONS` | `50` | Max concurrent sessions |
| `--max-connections` | `MCP_MAX_CONNECTIONS` | `1000` | Max concurrent TCP connections (-1 = unlimited) |
| `--rate-limit` | `MCP_RATE_LIMIT_RPM` | `60` | Rate limit (requests/min) |
| `--exec-timeout` | `MCP_EXEC_TIMEOUT` | `30` | Tool execution timeout (seconds) |
| `--scan-responses` | `MCP_SCAN_RESPONSES` | `true` | Enable response scanning |
| `--block-pii` | `MCP_BLOCK_PII` | `true` | Block responses containing PII |
| `--block-secrets` | `MCP_BLOCK_SECRETS` | `true` | Block responses containing secrets |
| `--block-xss` | `MCP_BLOCK_XSS` | `true` | Block responses containing XSS |
| `--block-prompt-inject` | `MCP_BLOCK_PROMPT_INJECT` | `true` | Block responses containing prompt injection |
| `--redact` | `MCP_REDACT_ENABLED` | `false` | Enable secret/PII redaction |
| `--redact-pii` | `MCP_REDACT_PII` | `false` | Redact PII from responses |
| `--redact-secrets` | `MCP_REDACT_SECRETS` | `true` | Redact secrets from responses |
| `--redact-placeholder` | `MCP_REDACT_PLACEHOLDER` | `[REDACTED]` | Redaction placeholder text |
| `--tls` | `MCP_TLS_ENABLED` | `false` | Enable TLS transport |
| `--tls-cert` | `MCP_TLS_CERT` | _(empty)_ | Server certificate file (PEM) |
| `--tls-key` | `MCP_TLS_KEY` | _(empty)_ | Server private key file (PEM) |
| `--tls-client-ca` | `MCP_TLS_CLIENT_CA` | _(empty)_ | CA bundle for client certs (enables mTLS) |
| `--tls-min-version` | `MCP_TLS_MIN_VERSION` | `1.2` | Minimum TLS version: `1.2` or `1.3` |
| `--health-addr` | `MCP_HEALTH_ADDR` | _(empty)_ | Health endpoint listen address (empty = disabled) |
| `--health-check` | — | `false` | Perform a health check against `--health-addr` and exit (0=healthy, 1=unhealthy) — for Docker HEALTHCHECK |
| `--config` | `MCP_CONFIG_FILE` | _(empty)_ | JSON config file path |
| `--demo` | `MCP_DEMO_TOOLS` | `false` | Register demo tools (ping, system_info, echo) |
| `--ml` / `--ml-shadow` / `--ml-threshold` / `--ml-model` | `MCP_ML_*` | — | **Removed** (ML withdrawn 2026-11-23, code excised 2026-12-07) — passing them is now a flag-parse error |

### JSON Config File

```json
{
  "address": ":8081",
  "auth_token": "my-secret-token",
  "audit_log_path": "/var/log/mcp-audit.json",
  "max_sessions": 100,
  "max_connections": 1000,
  "rate_limit_rpm": 120,
  "exec_timeout_seconds": 30,
  "scan_responses": true,
  "block_on_pii": true,
  "block_on_secrets": true,
  "block_on_xss": true,
  "block_on_prompt_inject": true,
  "redact_enabled": true,
  "redact_pii": true,
  "redact_secrets": true,
  "redact_placeholder": "[REDACTED]",
  "tls_enabled": true,
  "tls_cert_file": "/etc/ssl/mcp/server.pem",
  "tls_key_file": "/etc/ssl/mcp/server.key",
  "tls_client_ca_file": "/etc/ssl/mcp/ca.pem",
  "tls_min_version": "1.3",
  "demo_tools": true
}
```

### Transport Modes

| Mode | Flag | Description |
|------|------|-------------|
| `tcp` | `--transport tcp` (default) | TCP listener, supports TLS/mTLS encryption for network deployments |
| `stdio` | `--transport stdio` | Standard MCP stdin/stdout transport for local clients (Claude Desktop, Cursor) |
| `http` | `--transport http` | Streamable HTTP (MCP 2025-06-18) — POST JSON-RPC to `/mcp` endpoint, with `Mcp-Session-Id` session management, SSE streaming via Accept header, DELETE for session termination, supports TLS-terminating reverse proxies |

### Health Endpoints

When `--health-addr` is set, a separate HTTP listener provides observability endpoints:

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/healthz` | `GET` | Liveness probe — returns `200 OK` if the server process is running |
| `/readyz` | `GET` | Readiness probe — returns `200 OK` if the server is ready to accept requests |
| `/stats` | `GET` | Server statistics as JSON (sessions, rate limits, tool calls, `active_connections`, `max_connections`) |

</details>

---

<details>
<summary><strong>🔐 RBAC & Policy Engine</strong></summary>

## RBAC Roles

AegisGate MCP enforces a 4-tier role hierarchy. Roles are ordered: `restricted < standard < privileged < admin`.

| Role | Level | Access | Example Tools |
|------|-------|--------|---------------|
| `restricted` | 0 | Read-only tools only | `ping`, `system_info`, `file_exists`, `git_status`, `git_log` |
| `standard` | 1 | Read + low-risk write | `file_read`, `code_search`, `web_search`, `file_copy` |
| `privileged` | 2 | Everything except high-risk execution | All tools except `shell_command`, `code_execute` |
| `admin` | 3 | All tools, no restrictions | All registered tools |

Role comparison uses `AgentRole.AtLeast()` — a `privileged` agent can access any tool that requires `standard` or `restricted`, but not tools that require `admin`.

## Policy Engine

The Policy Engine evaluates allow/deny rules before any tool executes. Rules support:

- **Tool name matching** — exact names and wildcard patterns
- **Agent role conditions** — apply rules only to specific roles
- **Risk score thresholds** — trigger on `RiskAbove` values
- **Priorities** — higher-priority rules evaluated first
- **Time windows** — restrict tools to specific time ranges
- **Parameter patterns** — match against tool call parameters
- **Actions** — allow, deny (with reason), log level, risk modifiers

### Built-in Policy Rules

Loaded via `LoadDefaultPolicies()`:

| Rule ID | Priority | Action | Condition | Description |
|---------|----------|--------|-----------|-------------|
| `block-shell-commands` | 100 | **Deny** | Tool names: `shell_command`, `bash`, `exec`, `cmd`, `terminal`; Roles: restricted, standard, privileged | Shell commands require admin role |
| `block-file-delete` | 90 | **Deny** | Tool names: `file_delete`, `rm`, `unlink`, `remove`; Roles: restricted, standard | File deletion requires privileged or admin role |
| `block-network-write` | 80 | **Deny** | Tool names: `http_request`, `web_search`, `fetch_url`, `curl`, `wget`; Roles: restricted | Network operations not allowed for restricted agents |
| `alert-high-risk` | 50 | **Allow + Alert** | Risk score > 70 | Flags high-risk operations for audit logging |

Custom rules can be added programmatically:

```go
server.AddPolicyRule(mcp.PolicyRule{
    ID:          "block-after-hours",
    Name:        "Block Dangerous Tools After Hours",
    Description: "No high-risk tools outside business hours",
    Condition: mcp.RuleCondition{
        ToolNames: []string{"shell_command", "file_delete"},
        TimeWindow: &mcp.TimeWindow{
            Start: "08:00",
            End:   "18:00",
        },
    },
    Action: mcp.RuleAction{
        Allow:      false,
        DenyReason: "High-risk tools only available during business hours",
        LogLevel:   "warn",
    },
    Priority: 75,
    Enabled:   true,
})
```

## Chain Analysis

The Chain Analyzer tracks sequences of tool calls within a session (rolling window of 20 calls) and flags suspicious patterns:

| Detection | Flag | Trigger |
|-----------|------|---------|
| **Privilege Escalation** | `privilege_escalation` | Low-risk tool call followed by a high-risk tool (`shell_command`, `file_delete`, `db_query`) |
| **Data Exfiltration** | `data_exfiltration_chain` | Read of sensitive data (`file_read`, `db_query`, `code_search`) followed by an external write (`http_request`, `file_write`, `web_search`) |
| **Repeated Dangerous Tools** | `repeated_dangerous_tools` | 3+ high-risk tool calls within the analysis window |

When any flag is raised, the chain risk is set to **High** and the event is logged at `WARN` level with the session ID, flags, and call count.

</details>

---

<details>
<summary><strong>✍️ Signature Verification</strong></summary>

AegisGate MCP supports ECDSA P-256 message signing to prevent request forgery and tampering.
Clients sign the canonical JSON of each request (with `Signature` and `KeyID` fields zeroed out)
and include the signature in the request header.

### Server Setup

```go
server, _ := mcp.NewSecuredMCPServer(cfg)

// Register a trusted client public key (SEC1 encoded)
server.AddTrustedKey("agent-001", clientPubKeySEC1)
```

### Client Signing (example)

```go
import (
    "crypto/ecdsa"
    "crypto/sha256"
    "crypto/rand"
    "encoding/hex"
)

func signRequest(privKey *ecdsa.PrivateKey, canonicalJSON []byte) string {
    hash := sha256.Sum256(canonicalJSON)
    sig, _ := ecdsa.SignASN1(rand.Reader, privKey, hash[:])
    return hex.EncodeToString(sig)
}
```

The server verifies the signature using `ecdsa.VerifyASN1` against the trusted public key.
If no `KeyID` or `Signature` is present, verification is skipped — allowing interoperability
with unsigned clients while enforcing signatures for clients that provide them.

</details>

---

<details>
<summary><strong>🧪 Testing & Performance</strong></summary>

## Test Coverage

**Every package is at or above a 90% per-package hard floor** — enforced in
CI by `scripts/check-package-coverage.sh`, which parses every per-package
coverage line from `go test -cover` output (including 0% lines from
packages with no tests) and fails the build if any package is below 90%.
There are no exemptions.

| Package | Coverage (floor: 90% per package) |
|---------|----------|
| `github.com/aegisgatesecurity/aegisgate-mcp` (root) | 92.2% |
| `cmd/mcp-server` | 93.3% |
| `examples/simple-server` | 93.1% |
| `internal/evasion` | 92.4% |
| `internal/textnorm/norm` | 92.7% |
| `internal/textnorm/transform` | 91.9% |

| Category | Tests | Coverage |
|----------|-------|----------|
| Unit + integration (pure Go) | 700+ | ≥90% in every package |
| Load / stress / burst / crush / chaos (build tag: `load`) | 32 | — |
| Benchmarks | 14 | — |
| Fuzz targets | 3 | — |
| Race detector | ✅ Clean | — |

### Running Tests

```bash
# Test suite (pure Go build)
CGO_ENABLED=0 go test ./... -count=1 -timeout 120s

# Per-package 90% coverage floor (same gate CI runs)
CGO_ENABLED=0 go test -cover ./... 2>&1 | tee test-output.txt
bash scripts/check-package-coverage.sh test-output.txt

# With race detector (-race requires a C toolchain)
CGO_ENABLED=1 go test -race -count=1 -timeout 300s ./...

# Load/stress/burst/crush/chaos tests (behind build tag)
go test -tags=load -count=1 -timeout 600s -v ./...

# Benchmarks (regression tracking)
go test -bench=. -benchmem -benchtime=5s ./...

# Fuzz testing (run for 60 seconds per target)
go test -fuzz=FuzzHandleRequest -fuzztime=60s ./...
```

### Performance Characteristics

Validated via the k6-style load test suite (`//go:build load`):

#### Core Performance

| Metric | Value | Test |
|--------|-------|------|
| Sustained throughput | 14,427 req/sec | `TestLoadSustainedThroughput` |
| p50 latency (100 concurrent) | 34 ms | `TestLoadConcurrentConnections` |
| p99 latency (100 concurrent) | 46 ms | `TestLoadConcurrentConnections` |
| Connection churn rate | 2,662 conn/sec | `TestConnectionChurn` |
| Goroutine leaks (10s soak) | 0 | `TestSoakStability` |
| Graceful shutdown under load | 1.6 ms | `TestShutdownUnderLoad` |

#### k6-Style Stress / Burst / Crush Results

| Metric | Value | Test |
|--------|-------|------|
| **Stress ramp-up (500 conns)** | 100% success, p99=65ms, 738 rps | `TestStressRampUp` |
| **Burst request spike (1000 reqs)** | 12,710 req/sec | `TestBurstRequestSpike` |
| **Burst recovery** | 0.99× baseline (instant) | `TestBurstRecovery` |
| **Crush beyond MaxConnections** | Enforced + server responsive | `TestCrushBeyondMaxConnections` |
| **Goroutine leak (500 churn)** | Δ=0 | `TestCrushGoroutineExplosion` |
| **FD leak (500 churn, 5 rounds)** | Δ=1 | `TestFDLeak` |
| **Graceful shutdown under load** | 1.6ms (50 active generators) | `TestChaosShutdownUnderLoadTCP` |
| **HTTP concurrent (50 clients)** | 2,290 rps, p99=16ms | `TestHTTPLoadConcurrent` |
| **HTTP sustained (20×30 pings)** | 0 goroutine leaks | `TestHTTPLoadSustained` |
| **Cross-transport latency** | HTTP 0.62× TCP | `TestCrossTransportLatency` |
| **Chaos random drops (30%)** | Server survived all | `TestChaosRandomDrops` |
| **Malformed flood (500 mixed)** | Server survived all | `TestCrushMalformedFlood` |

</details>

---

<details>
<summary><strong>📦 Zero Module Dependencies</strong></summary>

AegisGate MCP has **zero external module dependencies**. The `go.mod` file contains
no `require` directives. All third-party code (Unicode normalization and
related helpers) is vendored into `internal/` and `lib/`.

```
module github.com/aegisgatesecurity/aegisgate-mcp

go 1.27.4

// Zero external module dependencies (no `require` directives).
// All third-party code is vendored into internal/ — see NOTICE for details.
```

**Vendored components** (see `NOTICE` for full attribution):

| Component | License | Location |
|-----------|---------|----------|
| ~~onnxruntime_go (Go bindings)~~ | MIT | **Removed 2026-12-07** (ML excision) |
| ~~libonnxruntime.so (Microsoft)~~ | MIT | **Removed 2026-12-07** (ML excision) |
| golang.org/x/text (Unicode norm) | BSD-3-Clause | `internal/textnorm/` |

**Why this matters:**

- **Air-gapped deployment** — no `go mod download` needed, no supply chain risk
- **No transitive dependencies** — nothing to audit beyond vendored code
- **Reproducible builds** — the binary is identical across builds
- **Minimal attack surface** — all third-party code is visible and auditable
- **Fast compilation** — no dependency resolution overhead

</details>

---

<details>
<summary><strong>🏗️ Architecture & Protocol</strong></summary>

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                          AegisGate MCP Server                           │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  TCP Mode:                                                              │
│  ┌──────────┐    ┌──────────────┐    ┌───────────┐    ┌──────────────┐  │
│  │ TCP      │───▶│ Auth         │───▶│ Guardrails│───▶│ Response     │  │
│  │ Client   │    │ Middleware   │    │ (Rate +   │    │ Scan         │  │
│  │          │    │ (Token +     │    │  Chain)   │    │ (PII/Secrets │  │
│  │ (TLS/    │    │  Signature + │    │           │    │  /XSS/Inject)│  │
│  │  mTLS)   │    │  Session)    │    │           │    │              │  │
│  └──────────┘    └──────────────┘    └───────────┘    └──────┬───────┘  │
│                                                             │          │
│                                                             ▼          │
│  stdio Mode:                                    ┌──────────────────────┐ │
│  ┌──────────┐    (same security chain,          │   Request Handler    │ │
│  │ stdin /  │     stdin/stdout instead          │  ┌────────────────┐  │ │
│  │ stdout   │     of TCP)                      │  │  RBAC Check    │  │ │
│  └──────────┘                                  │  ├────────────────┤  │ │
│                                                 │  │  Policy Engine │  │ │
│                                                 │  ├────────────────┤  │ │
│                                                 │  │  Param Validate│  │ │
│                                                 │  ├────────────────┤  │ │
│                                                 │  │  Tool Registry │  │ │
│                                                 │  │  + Exec Timeout│  │ │
│                                                 │  └────────────────┘  │ │
│                                                 └──────────────────────┘ │
│                                                                         │
│  Health Endpoint (separate HTTP listener):                              │
│  ┌────────────────────────────────────────┐                             │
│  │  GET /healthz  → liveness              │                             │
│  │  GET /readyz   → readiness             │                             │
│  │  GET /stats    → server statistics     │                             │
│  └────────────────────────────────────────┘                             │
│                                                                         │
│  Audit Log: all MCP actions → file + in-memory (queryable)              │
└─────────────────────────────────────────────────────────────────────────┘
```

**Request flow:**

1. **TCP Client** connects (optionally over TLS/mTLS) or **stdio** sends JSON-RPC via stdin
2. **Auth Middleware** validates bearer token/API key (constant-time), verifies ECDSA signature, creates/validates session
3. **Guardrails** enforce rate limits, session limits, and run chain analysis
4. **Response Scan** (pre-execution parameter validation happens in handler)
5. **Request Handler** checks RBAC permissions, evaluates Policy Engine rules, validates required parameters against `inputSchema`, executes tool with timeout
6. **Response Scan** (post-execution) scans tool output for PII, secrets, XSS, prompt injection; redacts if enabled
7. **Audit Log** records the complete action chain

## MCP Protocol Support

AegisGate MCP implements the following JSON-RPC methods (MCP Protocol 2025-06-18):

| Method | Type | Description |
|--------|------|-------------|
| `initialize` | Request | Parses `clientInfo`, returns `serverInfo` + capabilities (tools, resources, prompts, logging) |
| `notifications/initialized` | Notification | Handled silently — no response sent (per MCP spec) |
| `notifications/cancelled` | Notification | Client-initiated cancellation — logged, no response sent |
| `notifications/tools/list_changed` | Server-initiated | Sent when tools are added or removed |
| `notifications/resources/list_changed` | Server-initiated | Sent when resources are added or removed |
| `notifications/resources/updated` | Server-initiated | Sent when a subscribed resource's content changes |
| `notifications/prompts/list_changed` | Server-initiated | Sent when prompts are added or removed |
| `tools/list` | Request | Returns registered tools with descriptions and `inputSchema`. Supports cursor-based pagination |
| `tools/call` | Request | Executes a tool after passing all security layers |
| `resources/list` | Request | Returns registered resources (URIs, names, descriptions). Supports cursor-based pagination |
| `resources/read` | Request | Reads a resource by URI — calls the registered `ResourceHandlerFunc` |
| `resources/templates/list` | Request | Returns registered URI templates for parameterized resources |
| `resources/subscribe` | Request | Subscribes the session to resource update notifications for a URI |
| `resources/unsubscribe` | Request | Removes a resource subscription |
| `prompts/list` | Request | Returns registered prompts (names, descriptions, arguments). Supports cursor-based pagination |
| `prompts/get` | Request | Gets a prompt by name with optional arguments — calls the registered `PromptHandlerFunc` |
| `ping` | Request | Health check — returns empty success response |

**Streamable HTTP session management (v1.2.2+):**
- `POST /mcp` with `initialize` → response includes `Mcp-Session-Id` header
- `POST /mcp` with subsequent requests → must include `Mcp-Session-Id` header
- `DELETE /mcp` with `Mcp-Session-Id` header → terminates session (204 No Content)
- Sessions expire after 30 minutes of inactivity

</details>

---

<details>
<summary><strong>🏭 Use Cases & Deployment Scenarios</strong></summary>

AegisGate MCP serves any environment where AI agents interact with tools — from cloud
SaaS platforms to enterprise data pipelines to OT/ICS plant networks. The same 23
security layers apply regardless of deployment context.

### General Deployments

- **Cloud SaaS** — protect user-facing AI features from prompt injection and data exfiltration
- **Enterprise data access** — enforce RBAC and audit logging on agent-driven database queries
- **CI/CD automation** — restrict what AI-assisted pipelines can execute
- **Air-gapped networks** — zero dependencies means the server runs with no internet access

### OT/ICS Environments

In an OT/ICS environment, AegisGate MCP sits between AI agents and critical infrastructure tools:

```
AI Agent (Claude, Cursor, custom)
    │
    ▼
┌──────────────────┐
│  AegisGate MCP   │  ← 24 security layers
│  (TLS/mTLS)      │
└────────┬─────────┘
         │
    ┌────┼────┬────┬────┐
    ▼    ▼    ▼    ▼    ▼
  SCADA  PLC  Hist  Tag  Log
  Read  Status Query DB  Analyzer
```

**Typical deployment scenarios:**

- **Read-only monitoring agent** — `restricted` role, can query SCADA status and historian data but cannot issue commands
- **Maintenance agent** — `standard` role, can read files and search code during troubleshooting
- **Operations agent** — `privileged` role, can interact with most tools but cannot execute shell commands
- **Admin agent** — `admin` role, full access for authorized maintenance windows

**Security features particularly relevant to OT/ICS:**

- **TLS/mTLS** encrypts all traffic on the plant network
- **Time-window policies** restrict high-risk tools to maintenance windows
- **Chain analysis** detects if an agent reads sensitive process data then attempts an external network write (exfiltration)
- **Audit logging** provides a complete chain of custody for compliance (NERC CIP, IEC 62443)
- **Air-gapped operation** — zero dependencies means the server can be deployed on isolated networks with no internet access

</details>

---

## Demo Tools

Enable demo tools with the `--demo` flag or by calling `RegisterDemoTools()` in library mode.
These are safe, read-only tools that do not access the filesystem, network, or any external resources.

| Tool | Risk Level | Required Params | Description |
|------|-----------|-----------------|-------------|
| `ping` | 10 | _(none)_ | Returns `"pong"` — health check tool |
| `system_info` | 30 | _(none)_ | Returns Go version, OS, arch, CPU count, goroutine count, timestamp |
| `echo` | 20 | `message` (string) | Echoes back the provided message |

**Example — `system_info` response:**

```json
{
  "go_version": "go1.27.4",
  "os": "linux",
  "arch": "amd64",
  "cpus": 8,
  "goroutines": 12,
  "timestamp": "2026-10-08T08:58:00Z"
}
```

---

## Documentation

Detailed documentation is available in the `docs/` directory:

| Document | Description |
|----------|-------------|
| [`docs/getting-started.md`](docs/getting-started.md) | Installation, first run, and basic configuration |
| [`docs/deployment-guide.md`](docs/deployment-guide.md) | Production deployment: Docker, TLS, air-gapped setups |
| [`docs/admin-guide.md`](docs/admin-guide.md) | Administration: sessions, audit logs, RBAC management, policies |
| [`docs/how-to-guides.md`](docs/how-to-guides.md) | Task-specific guides: custom tools, signature verification, mTLS setup |
| [`docs/building-your-first-server.md`](docs/building-your-first-server.md) | Tutorial: build a complete secure MCP server from scratch with custom tools, RBAC, and policies |
| [`docs/integrating-with-cursor.md`](docs/integrating-with-cursor.md) | Connect Cursor to AegisGate MCP via Streamable HTTP transport |
| [`docs/comparison.md`](docs/comparison.md) | Feature comparison: AegisGate MCP vs official MCP SDKs and bolt-on wrappers |
| [`docs/owasp-mcp-top-10.md`](docs/owasp-mcp-top-10.md) | OWASP MCP Top 10 risk mapping — coverage for all 10 security risks |
| [`docs/v1.3.0-roadmap.md`](docs/v1.3.0-roadmap.md) | Roadmap for SSE streaming, server-initiated notifications, resource subscriptions, and resource templates (P1–P4 complete) |

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for version history and notable changes.

---

## When to Upgrade to AegisGate Platform

AegisGate MCP is a standalone secure MCP server framework — perfect for building
and running MCP servers with security built in. It's free, open source, and has
zero external dependencies.

When your needs grow beyond a single server, **[AegisGate Platform](https://github.com/aegisgatesecurity/aegisgate-platform)**
is the natural upgrade path:

| Need | AegisGate MCP (free) | AegisGate Platform |
|---|---|---|
| Secure MCP server framework | ✅ 24 layers, zero deps | ✅ Embedded MCP server |
| Proxy/gateway mode | ❌ Framework, not proxy | ✅ Sits between clients and all AI services |
| OAuth 2.0 / OIDC / SSO | ❌ Bearer tokens + API keys | ✅ SAML, OIDC, JWT |
| SIEM integration | ❌ File-based audit + Prometheus | ✅ Splunk, Elasticsearch, QRadar, Datadog (11 platforms) |
| Compliance frameworks | ❌ None | ✅ 31 frameworks (HIPAA, PCI, SOC 2, EU AI Act, NIST, etc.) |
| Multi-protocol (HTTP, A2A, ACP) | ❌ MCP only | ✅ 6 pillars |
| Enterprise scale | ⚠️ 250 connections, 25 sessions | ✅ Unlimited |

**Think of it this way:** AegisGate MCP is the secure foundation you build MCP
servers on. AegisGate Platform is the enterprise gateway that secures all AI
traffic across your organization — including MCP, HTTP, A2A, and ACP.

> **Other AegisGate products:**
> - **[AegisGate Rampart](https://github.com/aegisgatesecurity/aegisgate-rampart)** — Free local proxy for developers using Claude, Cursor, or Copilot
> - **[AegisGate Lens](https://github.com/aegisgatesecurity/aegisgate-lens)** — Free browser extension for everyday AI conversations

---

## Trademark


**AegisGate Security™** is a trademark of AegisGate Security, LLC, filed with the
United States Patent and Trademark Office (USPTO). The mark was published for
opposition on October 13, 2026.

**AegisGate MCP** is an unregistered product name of AegisGate Security, LLC.
The ™ symbol is not used for this product name, as it has not been separately
filed as a trademark application. Use of the "AegisGate Security" mark is
governed by the Lanham Act (15 U.S.C. § 1126) and applicable state trademark
law.

Permission is granted to use the AegisGate name and marks in connection with
the unmodified open-source software distribution as published on GitHub. Use
of the AegisGate name, logo, or other brand assets in derivative works,
commercial products, service offerings, or marketing materials requires prior
written permission from AegisGate Security, LLC.

Contact: legal@aegisgatesecurity.io

## Open-Source License

AegisGate MCP is **open-source software** released under the Apache 2.0 license — see [LICENSE](LICENSE) for the full text and [NOTICE](NOTICE) for attribution. All features are free to use, self-host, and modify. Enterprise support is available by contacting sales@aegisgatesecurity.io.

| Edition | License | Features |
|---------|---------|----------|
| **Community** | Apache 2.0 | 24 security layers, 132 regex patterns, 4-tier RBAC, tamper-evident audit hash chain, zero external dependencies |

### IP Notice

AegisGate's core technologies are patent pending with the USPTO (Provisional App. Nos. 64/153,573–64/153,577, filed September 12, 2026; 64/174,824, filed October 12, 2026; and 64/180,722, filed October 20, 2026; and 64/184,057, filed October 26, 2026). Source code is © 2025-2026 AegisGate Security, LLC. Licensed under Apache 2.0.

## Roadmap-Adjacent Notes

- **Pattern growth is corpus-first:** detection patterns are added only with benign-corpus adjudication.
- **Detection stays deterministic.** ML was withdrawn org-wide 2026-11-23 and the withdrawn code was fully excised 2026-12-07 — no model ships.
- **On the roadmap:** SSE streaming and server notifications (see docs/v1.3.0-roadmap.md).
