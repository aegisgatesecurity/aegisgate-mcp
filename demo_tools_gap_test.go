// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate MCP — Demo Tools Gap-Closure Tests (task #9 Cluster B)
// =========================================================================
// Targets the uncovered statements in demo_tools.go identified by the
// coverage profile. RegisterDemoTools has five `return err` branches:
//   - RegisterTool("ping") error        — reachable, pinned by
//                                         TestDemoToolsGapDoubleRegisterFailsAtPing
//                                         (duplicate registration).
//   - RegisterTool("system_info") error — reachable, pinned by
//                                         TestDemoToolsGapDuplicateSystemInfoAborts.
//   - RegisterTool("echo") error        — reachable, pinned by
//                                         TestDemoToolsGapDuplicateEchoAborts.
//   - RegisterToolHandler x3 error legs — UNREACHABLE from any caller:
//                                         ToolRegistry.RegisterHandler only
//                                         fails on an empty tool name, and
//                                         RegisterDemoTools passes hardcoded
//                                         non-empty literals ("ping",
//                                         "system_info", "echo"). Left
//                                         uncovered honestly — no exemption,
//                                         no skip.
// Handler bodies are also pinned directly (return values, risk levels,
// schema shape) rather than only through the JSON-RPC path.
// =========================================================================

package mcpsecurity

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"
)

// newDemoTestServer builds a server with demo tools NOT auto-registered,
// so each test controls registration order explicitly.
func newDemoTestServer(t *testing.T) *SecuredMCPServer {
	t.Helper()
	cfg := DefaultServerConfig()
	cfg.Address = "127.0.0.1:0"
	cfg.DemoTools = false
	srv, err := NewSecuredMCPServer(cfg)
	if err != nil {
		t.Fatalf("NewSecuredMCPServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Stop() })
	return srv
}

// TestDemoToolsGapRegistrationSurface pins the happy path: three tools,
// the documented risk levels (ping 10, system_info 30, echo 20), and the
// input-schema shapes (empty object schemas for ping/system_info, a
// required "message" string for echo).
func TestDemoToolsGapRegistrationSurface(t *testing.T) {
	srv := newDemoTestServer(t)
	if err := RegisterDemoTools(srv); err != nil {
		t.Fatalf("RegisterDemoTools: %v", err)
	}

	if got := srv.handler.Registry.Count(); got != 3 {
		t.Fatalf("expected 3 registered tools, got %d", got)
	}

	wantRisk := map[string]int{"ping": 10, "system_info": 30, "echo": 20}
	for name, want := range wantRisk {
		if got := srv.handler.Registry.GetRiskLevel(name); got != want {
			t.Errorf("tool %q: risk level = %d, want %d", name, got, want)
		}
	}

	// ping and system_info advertise an empty object schema.
	for _, name := range []string{"ping", "system_info"} {
		schema := srv.handler.Registry.GetInputSchema(name)
		if schema == nil {
			t.Fatalf("tool %q: nil input schema", name)
		}
		if schema["type"] != "object" {
			t.Errorf("tool %q: schema type = %v, want object", name, schema["type"])
		}
		props, ok := schema["properties"].(map[string]interface{})
		if !ok || len(props) != 0 {
			t.Errorf("tool %q: schema properties = %v, want empty map", name, schema["properties"])
		}
		req, ok := schema["required"].([]interface{})
		if !ok || len(req) != 0 {
			t.Errorf("tool %q: schema required = %v, want empty list", name, schema["required"])
		}
	}

	// echo requires a string "message".
	echoSchema := srv.handler.Registry.GetInputSchema("echo")
	if echoSchema == nil {
		t.Fatal("tool echo: nil input schema")
	}
	echoReq, ok := echoSchema["required"].([]interface{})
	if !ok || len(echoReq) != 1 || echoReq[0] != "message" {
		t.Errorf("tool echo: required = %v, want [message]", echoSchema["required"])
	}
	echoProps, ok := echoSchema["properties"].(map[string]interface{})
	if !ok {
		t.Fatalf("tool echo: properties = %v, want map", echoSchema["properties"])
	}
	msgProp, ok := echoProps["message"].(map[string]interface{})
	if !ok {
		t.Fatalf("tool echo: properties.message = %v, want map", echoProps["message"])
	}
	if msgProp["type"] != "string" {
		t.Errorf("tool echo: properties.message.type = %v, want string", msgProp["type"])
	}
}

// TestDemoToolsGapPingHandler pins the ping handler contract directly:
// it always returns the literal "pong" and no error, regardless of params.
func TestDemoToolsGapPingHandler(t *testing.T) {
	srv := newDemoTestServer(t)
	if err := RegisterDemoTools(srv); err != nil {
		t.Fatalf("RegisterDemoTools: %v", err)
	}
	handler, ok := srv.handler.Registry.GetHandler("ping")
	if !ok {
		t.Fatal("ping handler not registered")
	}

	for _, params := range []map[string]interface{}{
		nil,
		{},
		{"unexpected": "value"},
	} {
		got, err := handler(context.Background(), params)
		if err != nil {
			t.Fatalf("ping handler(params=%v): unexpected error: %v", params, err)
		}
		if got != "pong" {
			t.Errorf("ping handler(params=%v): got %v (%T), want \"pong\"", params, got, got)
		}
	}
}

// TestDemoToolsGapSystemInfoHandler pins the system_info handler payload:
// runtime go_version/os/arch/cpus, a positive goroutine count, and a UTC
// RFC3339 timestamp.
func TestDemoToolsGapSystemInfoHandler(t *testing.T) {
	srv := newDemoTestServer(t)
	if err := RegisterDemoTools(srv); err != nil {
		t.Fatalf("RegisterDemoTools: %v", err)
	}
	handler, ok := srv.handler.Registry.GetHandler("system_info")
	if !ok {
		t.Fatal("system_info handler not registered")
	}

	got, err := handler(context.Background(), nil)
	if err != nil {
		t.Fatalf("system_info handler: unexpected error: %v", err)
	}
	info, ok := got.(map[string]interface{})
	if !ok {
		t.Fatalf("system_info handler: got %T, want map[string]interface{}", got)
	}

	if info["go_version"] != runtime.Version() {
		t.Errorf("go_version = %v, want %s", info["go_version"], runtime.Version())
	}
	if info["os"] != runtime.GOOS {
		t.Errorf("os = %v, want %s", info["os"], runtime.GOOS)
	}
	if info["arch"] != runtime.GOARCH {
		t.Errorf("arch = %v, want %s", info["arch"], runtime.GOARCH)
	}
	if cpus, ok := info["cpus"].(int); !ok || cpus != runtime.NumCPU() {
		t.Errorf("cpus = %v (%T), want %d", info["cpus"], info["cpus"], runtime.NumCPU())
	}
	if goroutines, ok := info["goroutines"].(int); !ok || goroutines < 1 {
		t.Errorf("goroutines = %v (%T), want >= 1", info["goroutines"], info["goroutines"])
	}
	ts, ok := info["timestamp"].(string)
	if !ok {
		t.Fatalf("timestamp = %v (%T), want string", info["timestamp"], info["timestamp"])
	}
	if !strings.HasSuffix(ts, "Z") {
		t.Errorf("timestamp %q does not carry the UTC designator", ts)
	}
	if _, err := time.Parse(time.RFC3339, ts); err != nil {
		t.Errorf("timestamp %q is not valid RFC3339: %v", ts, err)
	}
}

// TestDemoToolsGapEchoHandler pins the echo handler contract: a string
// "message" echoes back verbatim; a missing or non-string message fails
// with the exact validation error.
func TestDemoToolsGapEchoHandler(t *testing.T) {
	srv := newDemoTestServer(t)
	if err := RegisterDemoTools(srv); err != nil {
		t.Fatalf("RegisterDemoTools: %v", err)
	}
	handler, ok := srv.handler.Registry.GetHandler("echo")
	if !ok {
		t.Fatal("echo handler not registered")
	}

	got, err := handler(context.Background(), map[string]interface{}{"message": "hello world"})
	if err != nil {
		t.Fatalf("echo handler: unexpected error: %v", err)
	}
	if got != "hello world" {
		t.Errorf("echo handler: got %v, want \"hello world\"", got)
	}

	// Empty-string message is still a valid string and echoes back.
	got, err = handler(context.Background(), map[string]interface{}{"message": ""})
	if err != nil {
		t.Fatalf("echo handler (empty message): unexpected error: %v", err)
	}
	if got != "" {
		t.Errorf("echo handler (empty message): got %q, want \"\"", got)
	}

	for _, params := range []map[string]interface{}{
		nil,
		{},
		{"message": 42},
		{"message": []string{"not", "a", "string"}},
		{"other": "value"},
	} {
		got, err = handler(context.Background(), params)
		if err == nil {
			t.Errorf("echo handler(params=%v): expected error, got %v", params, got)
			continue
		}
		if err.Error() != "parameter 'message' must be a string" {
			t.Errorf("echo handler(params=%v): error = %q, want \"parameter 'message' must be a string\"", params, err.Error())
		}
	}
}

// TestDemoToolsGapDuplicateSystemInfoAborts pins the RegisterTool("system_info")
// error branch: a pre-registered "system_info" makes RegisterDemoTools fail
// with the duplicate-tool error, leaving ping registered and system_info/echo
// unregistered (the function returns on first failure).
func TestDemoToolsGapDuplicateSystemInfoAborts(t *testing.T) {
	srv := newDemoTestServer(t)
	// Pre-register a tool that collides with the second demo registration.
	if err := srv.RegisterTool("system_info", "pre-existing collision", 1, map[string]interface{}{}); err != nil {
		t.Fatalf("pre-register system_info: %v", err)
	}

	err := RegisterDemoTools(srv)
	if err == nil {
		t.Fatal("expected error registering demo tools over a pre-existing system_info")
	}
	if !strings.Contains(err.Error(), "tool already registered: system_info") {
		t.Errorf("error = %q, want it to mention the system_info collision", err.Error())
	}

	// ping landed before the abort; the pre-existing system_info entry stays
	// untouched and no demo system_info/echo entries exist.
	if got := srv.handler.Registry.Count(); got != 2 {
		t.Errorf("registered tool count = %d after abort, want 2 (ping + pre-existing system_info)", got)
	}
	if _, ok := srv.handler.Registry.GetHandler("ping"); !ok {
		t.Error("ping handler missing after abort")
	}
	if _, ok := srv.handler.Registry.GetHandler("system_info"); ok {
		t.Error("system_info handler registered despite abort")
	}
	if _, ok := srv.handler.Registry.GetHandler("echo"); ok {
		t.Error("echo handler registered despite abort")
	}
	// The pre-existing system_info entry was not overwritten by the demo tool.
	if got := srv.handler.Registry.GetRiskLevel("system_info"); got != 1 {
		t.Errorf("pre-existing system_info risk level = %d after abort, want 1", got)
	}
}

// TestDemoToolsGapDuplicateEchoAborts pins the RegisterTool("echo") error
// branch: a pre-registered "echo" makes RegisterDemoTools fail after ping
// and system_info have landed.
func TestDemoToolsGapDuplicateEchoAborts(t *testing.T) {
	srv := newDemoTestServer(t)
	if err := srv.RegisterTool("echo", "pre-existing collision", 1, map[string]interface{}{}); err != nil {
		t.Fatalf("pre-register echo: %v", err)
	}

	err := RegisterDemoTools(srv)
	if err == nil {
		t.Fatal("expected error registering demo tools over a pre-existing echo")
	}
	if !strings.Contains(err.Error(), "tool already registered: echo") {
		t.Errorf("error = %q, want it to mention the echo collision", err.Error())
	}

	// ping and system_info landed; the pre-existing echo entry stays untouched.
	if got := srv.handler.Registry.Count(); got != 3 {
		t.Errorf("registered tool count = %d after abort, want 3 (ping, system_info + pre-existing echo)", got)
	}
	if _, ok := srv.handler.Registry.GetHandler("ping"); !ok {
		t.Error("ping handler missing after abort")
	}
	if _, ok := srv.handler.Registry.GetHandler("system_info"); !ok {
		t.Error("system_info handler missing after abort")
	}
	if _, ok := srv.handler.Registry.GetHandler("echo"); ok {
		t.Error("echo handler registered despite abort")
	}
	// The pre-existing echo entry was not overwritten by the demo tool.
	if got := srv.handler.Registry.GetRiskLevel("echo"); got != 1 {
		t.Errorf("pre-existing echo risk level = %d after abort, want 1", got)
	}
}

// TestDemoToolsGapDoubleRegisterFailsAtPing pins the first error branch:
// calling RegisterDemoTools twice on one server fails on the duplicate ping
// and leaves the registry unchanged (still exactly 3 tools).
func TestDemoToolsGapDoubleRegisterFailsAtPing(t *testing.T) {
	srv := newDemoTestServer(t)
	if err := RegisterDemoTools(srv); err != nil {
		t.Fatalf("first RegisterDemoTools: %v", err)
	}

	err := RegisterDemoTools(srv)
	if err == nil {
		t.Fatal("expected error registering demo tools twice")
	}
	if !strings.Contains(err.Error(), "tool already registered: ping") {
		t.Errorf("error = %q, want it to mention the ping collision", err.Error())
	}
	if got := srv.handler.Registry.Count(); got != 3 {
		t.Errorf("registered tool count after failed second registration = %d, want 3", got)
	}
}
