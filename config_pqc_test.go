// SPDX-License-Identifier: Apache-2.0
// PQC Phase B regression guard (per the Phase A inventory report):
// asserts that the MCP streamable-HTTP server's production TLS config
// (ServerConfigV2.BuildTLSConfig) negotiates the post-quantum hybrid
// X25519MLKEM768 key exchange with the default min version, and that the
// documented tls_min_version: "1.2" escape hatch still serves legacy
// TLS 1.2 clients.

package mcpsecurity

import (
	"crypto/tls"
	"net"
	"testing"
)

// probeHandshake dials the listener with the given client config and
// returns the negotiated protocol version and key-exchange group.
func probeHandshake(t *testing.T, ln net.Listener, clientCfg *tls.Config) (uint16, tls.CurveID) {
	t.Helper()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if tlsConn, ok := conn.(*tls.Conn); ok {
				_ = tlsConn.Handshake()
			}
			_ = conn.Close()
		}
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatalf("TLS handshake failed: %v", err)
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	return cs.Version, cs.CurveID
}

// PQC-1: default production server TLS config (TLSMinVersion unset → 1.3)
// negotiates X25519MLKEM768 with an MLKEM768-only TLS 1.3 client.
func TestServerTLSConfigNegotiatesX25519MLKEM768ByDefault(t *testing.T) {
	certFile, keyFile := generateSelfSignedCert(t)

	cfg := &ServerConfigV2{
		TLSEnabled:  true,
		TLSCertFile: certFile,
		TLSKeyFile:  keyFile,
		// TLSMinVersion empty → production default (now 1.3)
	}
	serverCfg, err := cfg.BuildTLSConfig()
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	if serverCfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("default server MinVersion = %#x, want TLS 1.3", serverCfg.MinVersion)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	version, group := probeHandshake(t, ln, &tls.Config{
		// Phase A probe pattern: offer ONLY the hybrid group.
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // test-only, throwaway self-signed cert
	})
	if version != tls.VersionTLS13 {
		t.Fatalf("negotiated version = %#x, want TLS 1.3", version)
	}
	if group != tls.X25519MLKEM768 {
		t.Fatalf("negotiated group = %v, want X25519MLKEM768 (post-quantum hybrid)", group)
	}
}

// Interop: the TLSMinVersion "1.2" escape hatch still serves legacy
// TLS 1.2 clients (documented product tradeoff — the knob is kept).
func TestServerTLSConfigEscapeHatchServesTLS12(t *testing.T) {
	certFile, keyFile := generateSelfSignedCert(t)

	cfg := &ServerConfigV2{
		TLSEnabled:    true,
		TLSCertFile:   certFile,
		TLSKeyFile:    keyFile,
		TLSMinVersion: "1.2", // explicit legacy opt-in
	}
	serverCfg, err := cfg.BuildTLSConfig()
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	if serverCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("escape-hatch MinVersion = %#x, want TLS 1.2", serverCfg.MinVersion)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	version, _ := probeHandshake(t, ln, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12, // legacy client: cannot do TLS 1.3
		InsecureSkipVerify: true,             //nolint:gosec // test-only, throwaway self-signed cert
	})
	if version != tls.VersionTLS12 {
		t.Fatalf("escape hatch negotiated %#x, want TLS 1.2 for legacy client", version)
	}
}

// Interop: a TLS 1.2-only client FAILS against the default config — the
// escape hatch is opt-in, not silent.
func TestServerTLSConfigDefaultRejectsTLS12Only(t *testing.T) {
	certFile, keyFile := generateSelfSignedCert(t)

	cfg := &ServerConfigV2{
		TLSEnabled:  true,
		TLSCertFile: certFile,
		TLSKeyFile:  keyFile,
	}
	serverCfg, err := cfg.BuildTLSConfig()
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, //nolint:gosec // test-only, throwaway self-signed cert
	})
	if err == nil {
		conn.Close()
		t.Fatal("TLS 1.2-only client unexpectedly succeeded against default (TLS 1.3-only) config")
	}
}
