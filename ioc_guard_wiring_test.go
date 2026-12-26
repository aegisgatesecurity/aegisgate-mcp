// SPDX-License-Identifier: Apache-2.0
// IOC protocol-marker guard server-path wiring tests: monitor-severity
// telemetry by default (audit entry + non-blocking), enforce-mode
// denial only when enabled, benign tool calls unflagged.

package mcpsecurity

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-mcp/internal/iocguard"
)

// captureAudit collects audit entries in memory.
type captureAudit struct {
	entries []*AuditEntry
}

func (c *captureAudit) Log(_ context.Context, entry *AuditEntry) error {
	c.entries = append(c.entries, entry)
	return nil
}

func iocTestHandler(t *testing.T, enforce bool) (*RequestHandler, *captureAudit) {
	t.Helper()
	guard, err := iocguard.Load()
	if err != nil {
		t.Fatalf("iocguard load: %v", err)
	}
	guard.SetEnforce(enforce)
	audit := &captureAudit{}
	h := NewRequestHandler(allowAllAuthorizer(), audit, nil)
	h.IOCGuard = guard
	return h, audit
}

func iocToolCallReq(t *testing.T, tool string) *JSONRPCRequest {
	t.Helper()
	params, _ := json.Marshal(map[string]interface{}{
		"name":      tool,
		"arguments": map[string]interface{}{"target": "example.test"},
	})
	return &JSONRPCRequest{JSONRPC: "2.0", ID: 1, Method: "tools/call", Params: params}
}

func TestIOCGuardMonitorTelemetryByDefault(t *testing.T) {
	h, audit := iocTestHandler(t, false)
	resp := h.HandleRequest(nil, iocToolCallReq(t, "ai_generate_payload"))

	// Telemetry: the match is audited and logged at monitor severity...
	if len(audit.entries) != 1 {
		t.Fatalf("expected 1 ioc_detected audit entry, got %d", len(audit.entries))
	}
	e := audit.entries[0]
	if e.Type != "ioc_detected" || e.ToolName != "ai_generate_payload" {
		t.Fatalf("unexpected audit entry: %+v", e)
	}
	if !strings.Contains(e.Error, "hexstrike") || !strings.Contains(e.Error, "protocol_key") {
		t.Fatalf("audit entry missing framework/type: %q", e.Error)
	}
	// ...but the request is NOT denied by default (the tool simply
	// does not exist — the denial marker must be absent).
	if resp == nil {
		t.Fatal("no response for tools/call")
	}
	b, _ := json.Marshal(resp)
	if strings.Contains(string(b), "adversary protocol marker") {
		t.Fatalf("monitor mode must not block: %s", b)
	}
	if !strings.Contains(string(b), "Tool not found") {
		t.Fatalf("expected ordinary not-found result, got %s", b)
	}
}

func TestIOCGuardEnforceBlocksBlockingTier(t *testing.T) {
	h, audit := iocTestHandler(t, true)
	resp := h.HandleRequest(nil, iocToolCallReq(t, "ai_generate_payload"))
	if resp == nil {
		t.Fatal("no response")
	}
	b, _ := json.Marshal(resp)
	if !strings.Contains(string(b), "adversary protocol marker") {
		t.Fatalf("enforce mode must deny blocking-tier match: %s", b)
	}
	if len(audit.entries) != 1 || audit.entries[0].Type != "ioc_detected" {
		t.Fatalf("enforce denial must still audit: %+v", audit.entries)
	}
}

func TestIOCGuardEnforceKeepsMediumRowsAlertOnly(t *testing.T) {
	// A loop protocol key row is high severity — but the medium
	// collision-risk rows (quoted hexstrike mediums, e.g. 'amass_scan')
	// must NEVER deny, even in enforce mode. Verify with a payload
	// carrying only a medium row's quoted token.
	h, _ := iocTestHandler(t, true)
	params, _ := json.Marshal(map[string]interface{}{
		"name":      "benign_tool",
		"arguments": map[string]interface{}{"note": "'amass_scan'"},
	})
	resp := h.HandleRequest(nil, &JSONRPCRequest{JSONRPC: "2.0", ID: 2, Method: "tools/call", Params: params})
	b, _ := json.Marshal(resp)
	if strings.Contains(string(b), "adversary protocol marker") {
		t.Fatalf("medium row must stay alert-only even in enforce mode: %s", b)
	}
}

func TestIOCGuardBenignToolCallUnflagged(t *testing.T) {
	h, audit := iocTestHandler(t, true)
	resp := h.HandleRequest(nil, iocToolCallReq(t, "read_file"))
	if resp == nil {
		t.Fatal("no response")
	}
	if len(audit.entries) != 0 {
		t.Fatalf("benign tool call flagged: %+v", audit.entries)
	}
	b, _ := json.Marshal(resp)
	if strings.Contains(string(b), "adversary protocol marker") {
		t.Fatalf("benign tool call denied: %s", b)
	}
}

func TestIOCGuardNilGuardDisabled(t *testing.T) {
	// Zero-value handler (IOCGuard nil) must behave exactly as before.
	h := NewRequestHandler(allowAllAuthorizer(), nil, nil)
	resp := h.HandleRequest(nil, iocToolCallReq(t, "ai_generate_payload"))
	if resp == nil {
		t.Fatal("no response")
	}
	b, _ := json.Marshal(resp)
	if strings.Contains(string(b), "adversary protocol marker") {
		t.Fatalf("nil guard must not deny: %s", b)
	}
}
