// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate MCP — secured_server.go Gap-Closure Tests (task #9 Cluster B)
// =========================================================================
// Targets the 18 uncovered statements in secured_server.go identified by the
// coverage profile. Reachability analysis, pinned here (no exemptions, no
// skips — assertion-based tests only):
//
// COVERED BY THIS FILE (11 statements):
//   - 209        wireHandlerChain TLS-config-error log
//     → TestServeGapTLSConfigErrorLogged
//   - 231        wrapWithSignatureVerification conn.Conn.RemoteAddr() leg
//     → TestServeGapSignatureWrapperConnAddr
//   - 367        isToolResultError json.Marshal-failure leg
//     → TestServeGapIsToolResultErrorMarshalFailure
//   - 453        ScanToolForPoisoning nil-scanner guard
//     → TestServeGapScanToolForPoisoningNilScanner
//   - 562        ServeWithOptions nil-opts default
//     → TestServeGapNilOptsDefaultsToTCP
//   - 584-585    health endpoint start (success)
//     → TestServeGapHealthEndpointStartsThenUnknownTransport
//   - 586        health endpoint listen-failure return
//     → TestServeGapHealthEndpointListenError
//   - 596        stdio chain closure body
//     → TestServeGapStdioClosureProcessesRequest
//   - 639        http chain closure body
//     → TestServeGapHTTPClosureThenSignalShutdown
//   - 668        http transport.start failure return
//     → TestServeGapHTTPListenError
//
// UNREACHABLE FROM THE PUBLIC API (left uncovered honestly):
//   - 118        iocguard.Load() error leg — Load reads the embedded
//     dataFS; the committed protocol-marker subset always exists
//     and parses (iocguard's own package tests depend on it).
//   - 150        RegisterDemoTools error leg — NewSecuredMCPServer registers
//     demo tools into a fresh per-server registry with hardcoded
//     non-empty names; a collision cannot occur.
//   - 513        SecuredMCPServer.Stop error leg — Server.Stop() returns nil
//     unconditionally.
//   - 615        empty select-case body (0 statements).
//   - 620        stdio transport error log — stdioTransport.run() returns nil
//     unconditionally (all read errors are filtered to io.EOF).
//   - 660-664    http elicitation callback closure — only invoked when a tool
//     handler calls srv.ElicitInput; ServeWithOptions never exposes
//     the server handle, so no eliciting tool can be registered
//     through the public API.
package mcpsecurity

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// gapCaptureSlog redirects the default slog logger to a buffer at the given
// level for the duration of the test (restored on cleanup).
func gapCaptureSlog(t *testing.T, level slog.Level) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: level})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// gapFreeAddr reserves a loopback port, releases it, and returns its address
// for the caller to rebind through the code under test.
func gapFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("release reserved port: %v", err)
	}
	return addr
}

// ============================================================================
// secured_server.go:209 — wireHandlerChain TLS-config error log
// ============================================================================

// TestServeGapTLSConfigErrorLogged covers the slog.Error leg in
// wireHandlerChain when BuildTLSConfig fails: TLS enabled but the cert/key
// files do not exist. The server must still be constructed (fail-open on TLS
// config, error logged).
func TestServeGapTLSConfigErrorLogged(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.Address = "127.0.0.1:0"
	cfg.AuditLogPath = ""
	cfg.TLSEnabled = true
	cfg.TLSCertFile = "/nonexistent-gap-cert.pem"
	cfg.TLSKeyFile = "/nonexistent-gap-key.pem"

	srv, err := NewSecuredMCPServer(cfg)
	if err != nil {
		t.Fatalf("NewSecuredMCPServer with broken TLS config: %v", err)
	}
	if srv == nil {
		t.Fatal("expected a constructed server despite TLS config error")
	}
	defer srv.Stop()

	// NewSecuredMCPServer lazily installs the process log filter (sync.Once
	// in handler.go), which replaces the default logger. Capture from here on
	// and re-run the chain wiring to exercise the TLS-error leg deterministically.
	buf := gapCaptureSlog(t, slog.LevelError)
	srv.wireHandlerChain()

	out := buf.String()
	if !strings.Contains(out, "TLS config error") {
		t.Errorf("expected 'TLS config error' in slog output, got: %s", out)
	}
}

// ============================================================================
// secured_server.go:231 — signature wrapper conn.Conn.RemoteAddr() leg
// ============================================================================

// TestServeGapSignatureWrapperConnAddr covers the connAddr assignment in
// wrapWithSignatureVerification: a request carrying KeyID+Signature against a
// server whose signature verifier is enabled (it is, by default) and a real
// network connection. The bogus signature must be rejected with ErrorForbidden
// and the inner handler must never run.
func TestServeGapSignatureWrapperConnAddr(t *testing.T) {
	buf := gapCaptureSlog(t, slog.LevelWarn)

	cfg := DefaultServerConfig()
	cfg.Address = "127.0.0.1:0"
	cfg.AuditLogPath = ""
	srv, err := NewSecuredMCPServer(cfg)
	if err != nil {
		t.Fatalf("NewSecuredMCPServer: %v", err)
	}
	defer srv.Stop()
	if !srv.sigVerifier.Enabled() {
		t.Fatal("signature verifier should be enabled by default")
	}
	srv.AddTrustedKey("gap-key", []byte("not-a-valid-sec1-key"))

	// Real TCP connection pair so conn.Conn.RemoteAddr() works.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	dialer, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer dialer.Close()
	serverSide, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer serverSide.Close()

	innerCalled := false
	inner := func(conn *Connection, req *JSONRPCRequest) *JSONRPCResponse {
		innerCalled = true
		return &JSONRPCResponse{JSONRPC: JSONRPCVersion, ID: req.ID, Result: json.RawMessage(`{}`)}
	}
	wrapped := srv.wrapWithSignatureVerification(inner)

	conn := &Connection{ID: "gap-conn", Conn: serverSide, Session: &Session{ID: "gap-session"}}
	req := &JSONRPCRequest{
		JSONRPC:   JSONRPCVersion,
		ID:        5,
		Method:    "tools/list",
		KeyID:     "gap-key",
		Signature: "bm90LWEtdmFsaWQtc2ln",
	}

	resp := wrapped(conn, req)
	if resp == nil {
		t.Fatal("expected a rejection response, got nil")
	}
	if resp.Error == nil {
		t.Fatal("expected ErrorForbidden rejection for bogus signature")
	}
	if resp.Error.Code != ErrorForbidden {
		t.Errorf("error code = %d, want %d (ErrorForbidden)", resp.Error.Code, ErrorForbidden)
	}
	if innerCalled {
		t.Error("inner handler must not run for a rejected signature")
	}
	if !strings.Contains(buf.String(), "signature verification rejected request") {
		t.Errorf("expected rejection warning in slog output, got: %s", buf.String())
	}
}

// ============================================================================
// secured_server.go:367 — isToolResultError marshal-failure leg
// ============================================================================

// TestServeGapIsToolResultErrorMarshalFailure covers the json.Marshal error
// leg: an unmarshalable Result (channel) makes isToolResultError return false.
func TestServeGapIsToolResultErrorMarshalFailure(t *testing.T) {
	// Unmarshalable result → marshal fails → false (the covered leg).
	if isToolResultError(&JSONRPCResponse{Result: make(chan int)}) {
		t.Error("isToolResultError with unmarshalable Result = true, want false")
	}
	// Sanity: the well-formed paths behave as documented.
	if !isToolResultError(&JSONRPCResponse{Result: CallToolResult{IsError: true}}) {
		t.Error("isToolResultError with IsError=true result = false, want true")
	}
	if isToolResultError(&JSONRPCResponse{Result: CallToolResult{IsError: false}}) {
		t.Error("isToolResultError with IsError=false result = true, want false")
	}
	if isToolResultError(&JSONRPCResponse{Result: nil}) {
		t.Error("isToolResultError with nil Result = true, want false")
	}
}

// ============================================================================
// secured_server.go:453 — ScanToolForPoisoning nil-scanner guard
// ============================================================================

// TestServeGapScanToolForPoisoningNilScanner covers the nil-scanner early
// return: NewRequestHandler always installs a scanner, so the guard is only
// reachable by clearing it (same package). The guard must return nil without
// panicking, and restoring the scanner must keep normal operation working.
func TestServeGapScanToolForPoisoningNilScanner(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.Address = "127.0.0.1:0"
	cfg.AuditLogPath = ""
	srv, err := NewSecuredMCPServer(cfg)
	if err != nil {
		t.Fatalf("NewSecuredMCPServer: %v", err)
	}
	defer srv.Stop()

	if srv.handler.ToolPoisoningScanner == nil {
		t.Fatal("default request handler should install a tool-poisoning scanner")
	}

	saved := srv.handler.ToolPoisoningScanner
	srv.handler.ToolPoisoningScanner = nil
	if got := srv.ScanToolForPoisoning("gap-tool", "a description", nil); got != nil {
		t.Errorf("ScanToolForPoisoning with nil scanner = %v, want nil", got)
	}

	// Restore: with a scanner installed the clean tool still scans to nil
	// (no panic, no false positive on a plain name/description).
	srv.handler.ToolPoisoningScanner = saved
	if got := srv.ScanToolForPoisoning("gap-tool", "a description", nil); got != nil {
		t.Errorf("ScanToolForPoisoning with scanner restored = %v, want nil", got)
	}
}

// ============================================================================
// secured_server.go:562 — ServeWithOptions nil-opts default (tcp) + signals
// ============================================================================

// TestServeGapNilOptsDefaultsToTCP covers the opts==nil default in
// ServeWithOptions: DefaultServeOptions selects the tcp transport, the server
// binds, and a SIGTERM to the process shuts it down cleanly (nil error).
func TestServeGapNilOptsDefaultsToTCP(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.Address = "127.0.0.1:0"
	cfg.AuditLogPath = ""

	done := make(chan error, 1)
	go func() { done <- ServeWithOptions(cfg, nil) }()

	// Give the server time to bind and register its signal handler.
	time.Sleep(300 * time.Millisecond)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM self: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeWithOptions(cfg, nil) = %v, want nil", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("ServeWithOptions(cfg, nil) did not shut down after SIGTERM")
	}
}

// ============================================================================
// secured_server.go:584-585 / 586 — health endpoint start legs
// ============================================================================

// TestServeGapHealthEndpointStartsThenUnknownTransport covers the health
// endpoint success legs: the health server starts, then the transport switch
// falls through to the unknown-transport error. The deferred cancel must also
// shut the health listener down (proven by rebinding the same port).
func TestServeGapHealthEndpointStartsThenUnknownTransport(t *testing.T) {
	healthAddr := gapFreeAddr(t)

	cfg := DefaultServerConfig()
	cfg.Address = "127.0.0.1:0"
	cfg.AuditLogPath = ""
	err := ServeWithOptions(cfg, &ServeOptions{Transport: "bogus", HealthAddr: healthAddr})
	if err == nil {
		t.Fatal("expected unknown-transport error, got nil")
	}
	if !strings.Contains(err.Error(), "unknown transport") {
		t.Errorf("error = %v, want it to mention 'unknown transport'", err)
	}

	// The health listener must be gone once ServeWithOptions returned: its
	// shutdown goroutine reacts to the deferred cancel. Retry briefly to
	// absorb goroutine-scheduling latency.
	var rebindErr error
	deadline := time.Now().Add(5 * time.Second)
	for {
		var ln net.Listener
		ln, rebindErr = net.Listen("tcp", healthAddr)
		if rebindErr == nil {
			ln.Close()
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if rebindErr != nil {
		t.Errorf("health listener still bound after shutdown: %v", rebindErr)
	}
}

// TestServeGapHealthEndpointListenError covers the health endpoint failure
// return: with the health address already occupied, hs.start fails and
// ServeWithOptions returns the wrapped "health endpoint" error before any
// transport starts.
func TestServeGapHealthEndpointListenError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	cfg := DefaultServerConfig()
	cfg.Address = "127.0.0.1:0"
	cfg.AuditLogPath = ""
	err = ServeWithOptions(cfg, &ServeOptions{Transport: "bogus", HealthAddr: ln.Addr().String()})
	if err == nil {
		t.Fatal("expected health-endpoint error, got nil")
	}
	if !strings.Contains(err.Error(), "health endpoint") {
		t.Errorf("error = %v, want it to mention 'health endpoint'", err)
	}
}

// ============================================================================
// secured_server.go:596 — stdio chain closure body
// ============================================================================

// TestServeGapStdioClosureProcessesRequest covers the stdio chain closure:
// a real JSON-RPC request fed through os.Stdin must be processed by
// srv.handler.HandleRequest and the response written to os.Stdout, after
// which stdin EOF ends the transport and ServeWithOptions returns nil.
func TestServeGapStdioClosureProcessesRequest(t *testing.T) {
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	oldIn, oldOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = inR, outW
	t.Cleanup(func() {
		os.Stdin, os.Stdout = oldIn, oldOut
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
	})

	// One request, then EOF.
	if _, err := inW.WriteString(`{"jsonrpc":"2.0","id":42,"method":"ping"}` + "\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	if err := inW.Close(); err != nil {
		t.Fatalf("close request write end: %v", err)
	}

	cfg := DefaultServerConfig()
	cfg.Address = "127.0.0.1:0"
	cfg.AuditLogPath = ""
	if err := ServeWithOptions(cfg, &ServeOptions{Transport: "stdio"}); err != nil {
		t.Fatalf("ServeWithOptions stdio = %v, want nil", err)
	}

	// Transport has exited; drain the response and assert on it.
	if err := outW.Close(); err != nil {
		t.Fatalf("close stdout write end: %v", err)
	}
	got, err := io.ReadAll(outR)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var resp JSONRPCResponse
	if err := json.Unmarshal(got, &resp); err != nil {
		t.Fatalf("unmarshal response %q: %v", string(got), err)
	}
	if resp.JSONRPC != JSONRPCVersion {
		t.Errorf("response jsonrpc = %q, want %q", resp.JSONRPC, JSONRPCVersion)
	}
	if id, ok := resp.ID.(float64); !ok || id != 42 {
		t.Errorf("response id = %v (%T), want 42", resp.ID, resp.ID)
	}
	if resp.Error != nil {
		t.Errorf("unexpected error response: %+v", resp.Error)
	}
}

// ============================================================================
// secured_server.go:668 / 639 — http transport start error + chain closure
// ============================================================================

// TestServeGapHTTPListenError covers the http branch's transport.start
// failure return: with cfg.Address already occupied, net.Listen fails and
// ServeWithOptions propagates the wrapped error.
func TestServeGapHTTPListenError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	cfg := DefaultServerConfig()
	cfg.Address = ln.Addr().String()
	cfg.AuditLogPath = ""
	err = ServeWithOptions(cfg, &ServeOptions{Transport: "http"})
	if err == nil {
		t.Fatal("expected streamable-HTTP listen error, got nil")
	}
	if !strings.Contains(err.Error(), "streamable HTTP listen") {
		t.Errorf("error = %v, want it to mention 'streamable HTTP listen'", err)
	}
}

// TestServeGapHTTPClosureThenSignalShutdown covers the http chain closure
// body: real JSON-RPC requests driven over HTTP through ServeWithOptions's
// http transport (initialize → session, then tools/list with the session
// header), followed by a clean SIGTERM shutdown.
func TestServeGapHTTPClosureThenSignalShutdown(t *testing.T) {
	addr := gapFreeAddr(t)

	cfg := DefaultServerConfig()
	cfg.Address = addr
	cfg.AuditLogPath = ""

	done := make(chan error, 1)
	go func() { done <- ServeWithOptions(cfg, &ServeOptions{Transport: "http"}) }()

	client := &http.Client{Timeout: 5 * time.Second}
	url := "http://" + addr + "/mcp"

	// initialize → session ID in the response header.
	var resp *http.Response
	var err error
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err = client.Post(url, "application/json",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("initialize POST never succeeded: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize status = %d, want 200", resp.StatusCode)
	}
	sessionID := resp.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		t.Fatal("initialize response missing Mcp-Session-Id header")
	}

	// tools/list with the session header → runs the http chain closure.
	req2, err := http.NewRequest(http.MethodPost, url,
		strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`))
	if err != nil {
		t.Fatalf("build tools/list request: %v", err)
	}
	req2.Header.Set("Mcp-Session-Id", sessionID)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("tools/list POST: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("tools/list status = %d, want 200", resp2.StatusCode)
	}
	body, err := io.ReadAll(resp2.Body)
	if err != nil {
		t.Fatalf("read tools/list body: %v", err)
	}
	var got JSONRPCResponse
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal tools/list response %q: %v", string(body), err)
	}
	if got.Error != nil {
		t.Fatalf("tools/list returned error: %+v", got.Error)
	}
	if id, ok := got.ID.(float64); !ok || id != 2 {
		t.Errorf("tools/list response id = %v (%T), want 2", got.ID, got.ID)
	}
	if got.Result == nil {
		t.Error("tools/list response missing result")
	}

	// SIGTERM → graceful shutdown, nil error.
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM self: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeWithOptions http = %v, want nil", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("ServeWithOptions http did not shut down after SIGTERM")
	}
}
