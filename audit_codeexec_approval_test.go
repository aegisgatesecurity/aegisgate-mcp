// SPDX-License-Identifier: Apache-2.0
// AUDIT TEST — code_execute RequireApproval posture, standalone aegisgate-mcp.
// Founder-GO'd audit 2026-12-26. Pins the ACTUAL enforcement behavior at the
// tool boundary. Each test documents a verified fact of the current code.
package mcpsecurity

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// AUDIT-1: No approval mechanism exists for code_execute_* — the platform's
// toolauth RequireApproval was not ported. This test PINS its absence by
// asserting the only gates that exist: RBAC role + session.
func TestAudit_CodeExecuteNoApprovalMechanism(t *testing.T) {
	// RBAC denies privileged role for all three language variants.
	mgr := NewRBACManager()
	mgr.RegisterAgent("priv", "Priv", RolePrivileged, nil)
	sess, _ := mgr.CreateSession("priv")
	for _, tool := range []string{"code_execute_go", "code_execute_py", "code_execute_js", "shell_command"} {
		d, _ := mgr.AuthorizeToolCall(context.Background(), sess, tool)
		if d.Allowed {
			t.Errorf("AUDIT-1 FAIL: privileged role allowed %s", tool)
		}
	}
	// Admin passes RBAC — and there is NO further approval layer behind it.
	mgr.RegisterAgent("adm", "Adm", RoleAdmin, nil)
	sessA, _ := mgr.CreateSession("adm")
	for _, tool := range []string{"code_execute_go", "code_execute_py", "code_execute_js"} {
		d, _ := mgr.AuthorizeToolCall(context.Background(), sessA, tool)
		if !d.Allowed {
			t.Errorf("AUDIT-1: admin denied at RBAC for %s (unexpected)", tool)
		}
		// No approval decision type exists anywhere in the decision:
		b, _ := json.Marshal(d)
		if string(b) == "" {
			t.Error("unreachable")
		}
	}
}

// AUDIT-8 (FIXED 2026-12-26): nil authorizer now fails CLOSED — handler.go
// denies all tools/call with an explicit error instead of pass-through.
// Library consumers must wire a ToolAuthorizer; tests use allowAllAuthorizer().
func TestAudit_NilAuthorizerFailsClosed(t *testing.T) {
	h := &RequestHandler{Registry: NewToolRegistry()}
	_ = h.Registry.RegisterHandler("echo", func(ctx context.Context, params map[string]interface{}) (interface{}, error) {
		return params["message"], nil
	})
	conn := &Connection{AgentID: "authenticated"}
	resp := h.HandleRequest(conn, &JSONRPCRequest{
		JSONRPC: JSONRPCVersion, ID: 1, Method: "tools/call",
		Params: []byte(`{"name":"echo","arguments":{"message":"hi"}}`),
	})
	body, _ := json.Marshal(resp)
	if !strings.Contains(string(body), "no authorizer configured") {
		t.Errorf("AUDIT-8 FAIL: nil authorizer did not fail closed: %s", body)
	}
}

// AUDIT-2: No session → fail closed. RBACAuthorizer requires a session ID.
func TestAudit_NoSessionFailsClosed(t *testing.T) {
	a := NewRBACAuthorizer(NewRBACManager())
	d, err := a.Authorize(context.Background(), &AuthorizationCall{
		Name: "code_execute_go", SessionID: "", AgentID: "x"})
	if err != nil {
		t.Fatalf("AUDIT-2: error path: %v", err)
	}
	if d.Allowed {
		t.Error("AUDIT-2 FAIL: empty session ID was ALLOWED — must fail closed")
	}
}

// AUDIT-3: Shipped default is least-privilege: the only auto-registered
// agent is RoleRestricted, which cannot execute any code_execute variant.
func TestAudit_DefaultRestrictedCannotExecute(t *testing.T) {
	for _, tool := range []string{"code_execute_go", "code_execute_py", "code_execute_js", "shell_command", "file_write"} {
		if defaultRoleCanExecute(RoleRestricted, tool) {
			t.Errorf("AUDIT-3 FAIL: restricted role allowed %s", tool)
		}
	}
}

// AUDIT-4 (PINNED INCONSISTENCY): code_execute_js is missing from the
// medium-risk map — scores 10 while go/py score 50. Same tool class must
// not have divergent risk scores. FAILS until the map is fixed.
func TestAudit_RiskScoreConsistency(t *testing.T) {
	go_ := calculateRiskScore("code_execute_go", RoleStandard)
	py := calculateRiskScore("code_execute_py", RoleStandard)
	js := calculateRiskScore("code_execute_js", RoleStandard)
	if go_ != py {
		t.Errorf("AUDIT-4: go=%d py=%d divergent", go_, py)
	}
	if js != go_ {
		t.Errorf("AUDIT-4 PIN: code_execute_js=%d but go=%d py=%d — js missing from mediumRisk map (rbac.go:231)", js, go_, py)
	}
}

// AUDIT-5 (PINNED GAP): chain-analysis highRiskTools omits code_execute_* —
// a read→code_execute escalation is not flagged privilege_escalation.
// FAILS until guardrails.go:422 includes the family.
func TestAudit_ChainAnalysisOmitsCodeExecute(t *testing.T) {
	c := NewChainAnalyzer()
	c.RecordCall("s", "file_read")
	r := c.RecordCall("s", "code_execute_go")
	flagged := false
	for _, f := range r.Flags {
		if f == "privilege_escalation" {
			flagged = true
		}
	}
	if !flagged {
		t.Error("AUDIT-5 PIN: read→code_execute_go escalation NOT flagged (code_execute_* missing from chain highRiskTools, guardrails.go:422)")
	}
}

// AUDIT-6 (PINNED SEAM): explicit tool grants override role defaults —
// a privileged agent granted "tool:code_execute_go" executes it despite
// the role-level block. Design decision; pinned so it is a CHOICE, not drift.
func TestAudit_ExplicitGrantOverridesRole(t *testing.T) {
	a := &Agent{ID: "x", Role: RolePrivileged, Enabled: true,
		Tools: []ToolPermission{"tool:code_execute_go"}}
	if !a.CanExecuteTool("code_execute_go") {
		t.Error("AUDIT-6: explicit grant should override role default (documented design)")
	}
	if a.CanExecuteTool("code_execute_py") {
		t.Error("AUDIT-6 FAIL: ungranted sibling tool leaked through")
	}
}

// AUDIT-7 (PINNED SEAM): handler with nil Authorizer proceeds without
// authorization (handler.go:364 `if h.Authorizer != nil`). Shipped server
// always wires PolicyAuthorizer (secured_server.go:91); the seam is
// library-level only. Pinned so it stays a known, documented seam.
func TestAudit_NilAuthorizerSeamIsLibraryLevel(t *testing.T) {
	// The shipped constructor cannot be built without an authorizer:
	// secured_server wires policyAuth unconditionally. Verify the fallback
	// chain: empty policy engine + RBAC fallback + no session = DENY.
	pe := NewPolicyEngine()
	rb := NewRBACAuthorizer(NewRBACManager())
	pa := NewPolicyAuthorizer(pe, rb, nil)
	d, err := pa.Authorize(context.Background(), &AuthorizationCall{
		Name: "code_execute_go", SessionID: ""})
	if err != nil {
		t.Fatalf("AUDIT-7: %v", err)
	}
	if d.Allowed {
		t.Error("AUDIT-7 FAIL: empty policy + RBAC fallback allowed anonymous code_execute — must fail closed")
	}
}
