// SPDX-License-Identifier: Apache-2.0
// Tests for the simple-server example: the restructured handlers are
// exercised directly with real assertions, and setupServer is verified
// end-to-end (tool, resource, prompt, policies, banner).

package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	mcp "github.com/aegisgatesecurity/aegisgate-mcp"
)

func TestSetupServerBuildsConfiguredServer(t *testing.T) {
	srv, cfg, err := setupServer("127.0.0.1:0", "test-token")
	if err != nil {
		t.Fatalf("setupServer: %v", err)
	}
	defer srv.Stop()

	if cfg.Address != "127.0.0.1:0" {
		t.Errorf("cfg.Address = %q, want 127.0.0.1:0", cfg.Address)
	}
	if cfg.AuthToken != "test-token" {
		t.Errorf("cfg.AuthToken = %q, want test-token", cfg.AuthToken)
	}
	if !cfg.ScanResponses {
		t.Error("ScanResponses should be enabled")
	}
	if cfg.RateLimitRPM != 120 {
		t.Errorf("RateLimitRPM = %d, want 120", cfg.RateLimitRPM)
	}

	stats := srv.Stats()
	if got := stats["tools_registered"]; got != 1 {
		t.Errorf("tools_registered = %v, want 1", got)
	}
	if got := stats["resources_registered"]; got != 1 {
		t.Errorf("resources_registered = %v, want 1", got)
	}
	if got := stats["prompts_registered"]; got != 1 {
		t.Errorf("prompts_registered = %v, want 1", got)
	}
	// LoadDefaultPolicies must have loaded the built-in rules.
	if got := stats["policy_rules"]; got == 0 {
		t.Error("policy_rules = 0, want > 0 after LoadDefaultPolicies")
	}
}

func TestToolHandlerTimezones(t *testing.T) {
	ctx := context.Background()

	// Default timezone (UTC).
	res, err := toolHandler(ctx, nil)
	if err != nil {
		t.Fatalf("toolHandler(nil): %v", err)
	}
	s, ok := res.(string)
	if !ok {
		t.Fatalf("expected string result, got %T", res)
	}
	if _, err := time.Parse(time.RFC3339, s); err != nil {
		t.Errorf("result %q is not RFC3339: %v", s, err)
	}

	// Explicit timezone.
	res, err = toolHandler(ctx, map[string]interface{}{"timezone": "America/New_York"})
	if err != nil {
		t.Fatalf("toolHandler(America/New_York): %v", err)
	}
	if _, err := time.Parse(time.RFC3339, res.(string)); err != nil {
		t.Errorf("invalid RFC3339: %v", err)
	}

	// Non-string timezone falls back to UTC.
	res, err = toolHandler(ctx, map[string]interface{}{"timezone": 42})
	if err != nil {
		t.Fatalf("toolHandler(non-string tz): %v", err)
	}

	// Unknown timezone errors.
	if _, err := toolHandler(ctx, map[string]interface{}{"timezone": "Not/AZone"}); err == nil {
		t.Error("expected error for unknown timezone")
	} else if !strings.Contains(err.Error(), "Not/AZone") {
		t.Errorf("error should mention the timezone, got %q", err.Error())
	}
}

func TestResourceHandlerReturnsJSON(t *testing.T) {
	cfg := mcp.DefaultServerConfig()
	cfg.RateLimitRPM = 120
	h := resourceHandler(cfg)
	rc, err := h(context.Background(), "config://server/info")
	if err != nil {
		t.Fatalf("resourceHandler: %v", err)
	}
	if rc.URI != "config://server/info" {
		t.Errorf("URI = %q", rc.URI)
	}
	if rc.MimeType != "application/json" {
		t.Errorf("MimeType = %q", rc.MimeType)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(rc.Text), &decoded); err != nil {
		t.Fatalf("resource text is not valid JSON: %v\n%q", err, rc.Text)
	}
	if decoded["version"] != mcp.Version {
		t.Errorf("version = %v, want %s", decoded["version"], mcp.Version)
	}
	if decoded["protocol"] != mcp.ProtocolVersion {
		t.Errorf("protocol = %v, want %s", decoded["protocol"], mcp.ProtocolVersion)
	}
	if decoded["rate_limit"] != float64(120) {
		t.Errorf("rate_limit = %v, want 120", decoded["rate_limit"])
	}
}

func TestPromptHandler(t *testing.T) {
	// Missing filename errors.
	if _, err := promptHandler(context.Background(), map[string]string{}); err == nil {
		t.Error("expected error for missing filename")
	}

	// With filename, language auto-detected.
	res, err := promptHandler(context.Background(), map[string]string{"filename": "main.go"})
	if err != nil {
		t.Fatalf("promptHandler: %v", err)
	}
	if !strings.Contains(res.Description, "main.go") || !strings.Contains(res.Description, "auto-detect") {
		t.Errorf("unexpected description: %q", res.Description)
	}
	if len(res.Messages) != 1 || res.Messages[0].Role != "user" {
		t.Fatalf("unexpected messages: %+v", res.Messages)
	}
	content, _ := res.Messages[0].Content.(string)
	if !strings.Contains(content, "main.go") {
		t.Errorf("message content missing filename: %q", content)
	}

	// Explicit language.
	res, err = promptHandler(context.Background(), map[string]string{"filename": "app.py", "language": "python"})
	if err != nil {
		t.Fatalf("promptHandler with language: %v", err)
	}
	if !strings.Contains(res.Description, "python") {
		t.Errorf("language not in description: %q", res.Description)
	}
	content, _ = res.Messages[0].Content.(string)
	if !strings.Contains(content, "python best practices") {
		t.Errorf("language not in content: %q", content)
	}
}

func TestPrintBannerAuthStates(t *testing.T) {
	// Both branches of the auth line must produce output without panicking.
	cfgOn := mcp.DefaultServerConfig()
	cfgOn.AuthToken = "secret"
	printBanner(cfgOn)

	cfgOff := mcp.DefaultServerConfig()
	cfgOff.AuthToken = ""
	printBanner(cfgOff)
}

func TestSetupServerStartsAndStops(t *testing.T) {
	// Bind to an ephemeral port and run the server lifecycle.
	srv, _, err := setupServer("127.0.0.1:0", "")
	if err != nil {
		t.Fatalf("setupServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx) }()

	// Give the listener a moment, then shut down.
	time.Sleep(150 * time.Millisecond)
	cancel()
	select {
	case <-errCh:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not stop after context cancel")
	}
	if err := srv.Stop(); err != nil {
		t.Errorf("Stop: %v", err)
	}
}

func TestMainExitGracefulShutdownOnSIGINT(t *testing.T) {
	// Drive the real lifecycle: mainExit() starts the server on an
	// ephemeral port, we deliver SIGINT to ourselves (intercepted by
	// the signal.Notify inside mainExit), and it must shut down cleanly.
	savedArgs := os.Args
	defer func() { os.Args = savedArgs }()
	os.Args = []string{"simple-server", "--addr", "127.0.0.1:0"}

	codeCh := make(chan int, 1)
	go func() { codeCh <- mainExit() }()

	// Let the server come up, then signal shutdown.
	time.Sleep(250 * time.Millisecond)
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
		t.Fatalf("kill SIGINT: %v", err)
	}
	select {
	case code := <-codeCh:
		if code != 0 {
			t.Errorf("mainExit returned %d, want 0", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("mainExit did not return after SIGINT")
	}
}

func TestMainExitStartErrorStillShutsDown(t *testing.T) {
	// A busy port makes server.Start fail inside mainExit; the lifecycle
	// must still shut down cleanly on SIGINT and exit 0.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listener: %v", err)
	}
	defer ln.Close()
	busyAddr := ln.Addr().String()

	savedArgs := os.Args
	defer func() { os.Args = savedArgs }()
	os.Args = []string{"simple-server", "--addr", busyAddr}

	codeCh := make(chan int, 1)
	go func() { codeCh <- mainExit() }()

	time.Sleep(250 * time.Millisecond)
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
		t.Fatalf("kill SIGINT: %v", err)
	}
	select {
	case code := <-codeCh:
		if code != 0 {
			t.Errorf("mainExit returned %d, want 0", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("mainExit did not return after SIGINT")
	}
}

func TestRegisterFuncsRejectDuplicates(t *testing.T) {
	srv, cfg, err := setupServer("127.0.0.1:0", "")
	if err != nil {
		t.Fatalf("setupServer: %v", err)
	}
	defer srv.Stop()

	// Duplicate registration of each item must fail.
	if err := registerTool(srv); err == nil {
		t.Error("registerTool: expected duplicate-registration error")
	}
	if err := registerResource(srv, cfg); err == nil {
		t.Error("registerResource: expected duplicate-registration error")
	}
	if err := registerPrompt(srv); err == nil {
		t.Error("registerPrompt: expected duplicate-registration error")
	}
}

func TestMainExitBadFlag(t *testing.T) {
	savedArgs := os.Args
	defer func() { os.Args = savedArgs }()
	os.Args = []string{"simple-server", "--definitely-not-a-flag"}
	if code := mainExit(); code != 2 {
		t.Errorf("mainExit with bad flag returned %d, want 2", code)
	}
}
