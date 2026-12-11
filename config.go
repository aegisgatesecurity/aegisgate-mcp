// SPDX-License-Identifier: Apache-2.0
// Config — configuration for the standalone MCP security server.
// Replaces the platform's tier system with a simple, flat config.

package mcpsecurity

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"time"
)

// ServerConfigV2 is the top-level configuration for the MCP security server.
// It replaces the platform's tier-based config with simple, flat values.
type ServerConfigV2 struct {
	// Network
	Address string // Listen address (default ":8081")

	// Connections
	MaxConnections int // Max concurrent TCP connections (default 1000, -1 = unlimited)

	// Auth
	AuthToken string            // Global bearer token (if empty, no token auth)
	APIKeys   map[string]string // agentID → apiKey

	// Sessions
	MaxSessions    int
	SessionTimeout time.Duration

	// Guardrails
	MaxToolsPerSession int
	ExecTimeout        time.Duration
	RateLimitRPM       int
	// MaxCallsPerToolPerSession limits calls to a single tool per session.
	// 0 = unlimited. Useful for restricting high-risk tools.
	MaxCallsPerToolPerSession int
	// ToolRateOverrides sets per-tool RPM overrides. Tools not in this
	// map use the global RateLimitRPM. Example: {"exec": 5, "read_file": 120}
	ToolRateOverrides map[string]int

	// Response scanning
	ScanResponses       bool
	BlockOnPII          bool
	BlockOnSecrets      bool
	BlockOnXSS          bool
	BlockOnPromptInject bool

	// Secret redaction (alternative to blocking — scrubs sensitive data
	// from responses instead of blocking them entirely)
	RedactEnabled     bool
	RedactPII         bool
	RedactSecrets     bool
	RedactPlaceholder string

	// Audit
	AuditLogPath    string
	MaxAuditEntries int

	// STDIO validation
	EnableStdioValidation bool

	// TLS/mTLS transport (for encrypted connections)
	TLSEnabled      bool
	TLSCertFile     string // server certificate (PEM)
	TLSKeyFile      string // server private key (PEM)
	TLSClientCAFile string // CA bundle for client certs (enables mTLS)
	TLSMinVersion   string // "1.3" (default — post-quantum hybrid X25519MLKEM768) or "1.2" (legacy-client escape hatch)

	// Evasion detection (L2.5): detects common evasion techniques that
	// bypass L1 regex scanning — encoding (base64, URL, unicode, HTML
	// entities), splitting (zero-width chars, interleaving, word splitting),
	// obfuscation (leet speak, CamelCase, padding, markup injection), and
	// semantic evasion (role-play framing, instruction override).
	// Runs between L1 regex and L3 neural detection.
	EvasionDetection bool

	// IOC protocol-marker guard enforce mode. The guard itself is
	// always on (telemetry-first per the behavioral P0 doctrine):
	// matches are logged at monitor severity and audited as
	// "ioc_detected" entries. When true, blocking-tier (high-severity)
	// matches additionally DENY the tool call. Medium rows stay
	// alert-only (founder 2026-12-11 adjudication). Default OFF.
	IOCGuardEnforce bool

	// DemoTools registers three example tools (ping, system_info, echo)
	// on startup. Useful for testing and demonstration.
	DemoTools bool

	// TestAgent registers a restricted-role agent with access to demo tools
	// only. Used for pentesting and integration testing. The agent ID is
	// "authenticated" (the default agent ID when bearer token auth succeeds
	// without an explicit agentId in the initialize params).
	TestAgent bool
}

// DefaultServerConfig returns sensible defaults for a production MCP server.
func DefaultServerConfig() *ServerConfigV2 {
	return &ServerConfigV2{
		Address:               ":8081",
		MaxConnections:        250,
		MaxSessions:           25,
		SessionTimeout:        1 * time.Hour,
		MaxToolsPerSession:    100,
		ExecTimeout:           30 * time.Second,
		RateLimitRPM:          60,
		ScanResponses:         true,
		BlockOnPII:            true,
		BlockOnSecrets:        true,
		BlockOnXSS:            true,
		BlockOnPromptInject:   true,
		MaxAuditEntries:       10000,
		EnableStdioValidation: true,
		// Evasion detection enabled by default — catches encoded/obfuscated
		// content that bypasses L1 regex scanning.
		EvasionDetection: true,
	}
}

// ToGuardrailConfig converts to guardrail config.
func (c *ServerConfigV2) ToGuardrailConfig() *GuardrailConfig {
	return &GuardrailConfig{
		MaxSessions:               c.MaxSessions,
		MaxToolsPerSession:        c.MaxToolsPerSession,
		ExecTimeout:               c.ExecTimeout,
		RateLimitRPM:              c.RateLimitRPM,
		MaxCallsPerToolPerSession: c.MaxCallsPerToolPerSession,
		ToolRateOverrides:         c.ToolRateOverrides,
		Enabled:                   true,
	}
}

// ToSessionConfig converts to session config.
func (c *ServerConfigV2) ToSessionConfig() *SessionConfig {
	return &SessionConfig{
		MaxSessions:    c.MaxSessions,
		SessionTimeout: c.SessionTimeout,
		CleanupPeriod:  5 * time.Minute,
	}
}

// ToAuthConfig converts to auth config.
func (c *ServerConfigV2) ToAuthConfig() *AuthConfig {
	return &AuthConfig{
		BearerToken:     c.AuthToken,
		APIKeys:         c.APIKeys,
		SessionExpiry:   c.SessionTimeout,
		MaxAuthAttempts: 5,
	}
}

// BuildTLSConfig builds a *tls.Config from the server config.
// Returns nil if TLS is not enabled. If TLSClientCAFile is set,
// mutual TLS (client cert verification) is enabled.
func (c *ServerConfigV2) BuildTLSConfig() (*tls.Config, error) {
	if !c.TLSEnabled {
		return nil, nil
	}

	cert, err := tls.LoadX509KeyPair(c.TLSCertFile, c.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load server cert/key: %w", err)
	}

	// PQC Phase B: default min TLS 1.3 — the post-quantum hybrid
	// X25519MLKEM768 key exchange is negotiated by default (Go 1.24+).
	// "1.2" remains a supported explicit opt-in for legacy clients.
	minVer := tls.VersionTLS13
	switch c.TLSMinVersion {
	case "1.2":
		minVer = tls.VersionTLS12
	}

	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   uint16(minVer),
	}

	// mTLS: require client certificates
	if c.TLSClientCAFile != "" {
		caCert, err := os.ReadFile(c.TLSClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("read client CA file: %w", err)
		}
		caPool := x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("failed to parse client CA certificates from %s", c.TLSClientCAFile)
		}
		cfg.ClientCAs = caPool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return cfg, nil
}
