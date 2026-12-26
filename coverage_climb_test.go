// SPDX-License-Identifier: Apache-2.0
//
// coverage_climb_test.go — task #9 (Cluster B, aegisgate-mcp): close the
// remaining uncovered root-package statements to lift statement coverage from
// 97.83% to >= 98%.
//
// Every test asserts concrete expected behavior; no coverage exemptions.

package mcpsecurity

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-mcp/internal/evasion"
)

// climbConn builds a minimal connection for direct handler tests.
func climbConn() *Connection {
	return &Connection{ID: "climb-test"}
}

// climbReq builds a JSON-RPC request with the given method and params object.
func climbReq(method string, params interface{}, id interface{}) *JSONRPCRequest {
	raw, err := json.Marshal(params)
	if err != nil {
		panic(err)
	}
	return &JSONRPCRequest{JSONRPC: JSONRPCVersion, Method: method, Params: raw, ID: id}
}

// climbCallResult extracts the typed CallToolResult from a tools/call response.
func climbCallResult(t *testing.T, resp *JSONRPCResponse) CallToolResult {
	t.Helper()
	if resp == nil {
		t.Fatal("expected response")
	}
	cr, ok := resp.Result.(CallToolResult)
	if !ok {
		t.Fatalf("expected CallToolResult in response, got %T", resp.Result)
	}
	return cr
}

// ============================================================
// scanner.go: variant-scan loop and Redact overlap skip
// ============================================================

// TestScannerNilRegexPatternInVariantScanAndDedupe covers scanner.go's
// variant-scan loop: a nil-regex pattern must be skipped (continue) inside
// the variant loop, and a pattern that already matched during the original
// scan must not produce a duplicate finding for a normalized variant.
func TestScannerNilRegexPatternInVariantScanAndDedupe(t *testing.T) {
	sc := NewContentScannerWithPatterns([]*Pattern{
		{Name: "nil_regex_pattern", Regex: nil, Severity: SeverityMedium, Category: CatCredential, Description: "pattern with nil regex must be skipped"},
		{Name: "leet_dedupe", Regex: regexp.MustCompile(`(?i)h[4a]ck`), Severity: SeverityMedium, Category: CatCredential, Description: "matches original text and its normalized variant"},
	})

	// "h4ck" matches leet_dedupe in the original scan. L33t deobfuscation
	// maps '4'->'a' (adjacent to letter 'h'), producing the distinct variant
	// "hack". The variant loop re-checks every pattern against it: the
	// nil-regex pattern is skipped via continue, and leet_dedupe is deduped
	// because its name is already in the found set from the original scan.
	findings := sc.Scan("h4ck")

	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding (no duplicate from variant scan), got %d: %+v", len(findings), findings)
	}
	if findings[0].Pattern.Name != "leet_dedupe" {
		t.Errorf("expected finding from leet_dedupe, got %q", findings[0].Pattern.Name)
	}
	if findings[0].Match != "h4ck" {
		t.Errorf("expected match %q from original scan, got %q", "h4ck", findings[0].Match)
	}
}

// TestRedactSkipsOverlappingRanges covers scanner.go's overlapping-range skip
// in Redact: findings are applied in reverse start order, and a range that
// overlaps an already-redacted one is skipped.
func TestRedactSkipsOverlappingRanges(t *testing.T) {
	sc := NewContentScannerWithPatterns([]*Pattern{
		{Name: "cred_first", Regex: regexp.MustCompile(`12`), Severity: SeverityMedium, Category: CatCredential, Description: "overlapping range A"},
		{Name: "cred_second", Regex: regexp.MustCompile(`23`), Severity: SeverityMedium, Category: CatCredential, Description: "overlapping range B"},
	})

	// Findings: [0,2) and [1,3) overlap at '2'. Reverse-order application
	// redacts [1,3) first; the overlapping [0,2) range is then skipped,
	// leaving the leading '1' intact.
	out := sc.Redact("1234", &RedactConfig{Enabled: true, RedactSecrets: true})

	if out != "1[REDACTED]4" {
		t.Errorf("expected %q, got %q", "1[REDACTED]4", out)
	}
}

// ============================================================
// handler.go: tool-call execution branches
// ============================================================

// TestHandleCallToolCancelledContext covers handler.go's cancelled-context
// branch of the tool execution select. The public HandleRequest entry point
// hardcodes context.Background(), so this defensive branch is exercised via
// a direct handleCallTool call with a pre-cancelled context.
func TestHandleCallToolCancelledContext(t *testing.T) {
	h := &RequestHandler{Authorizer: allowAllAuthorizer(), Registry: NewToolRegistry()}
	err := h.Registry.RegisterHandler("blocker", func(ctx context.Context, params map[string]interface{}) (interface{}, error) {
		<-ctx.Done()
		// Keep resultCh unready so the select deterministically picks Done.
		time.Sleep(300 * time.Millisecond)
		return "too late", nil
	})
	if err != nil {
		t.Fatalf("register handler: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	req := climbReq("tools/call", map[string]interface{}{
		"name":      "blocker",
		"arguments": map[string]interface{}{},
	}, 1)
	resp := h.handleCallTool(ctx, climbConn(), req)

	if resp == nil {
		t.Fatal("expected response")
	}
	if resp.Error != nil {
		t.Fatalf("expected JSON-RPC success, got error: %+v", resp.Error)
	}
	cr := climbCallResult(t, resp)
	if !cr.IsError {
		t.Error("expected isError=true for cancelled execution")
	}
	if len(cr.Content) == 0 || cr.Content[0].Text != "Tool execution cancelled" {
		t.Errorf("expected 'Tool execution cancelled', got %+v", cr.Content)
	}
}

// TestHandleCallToolUnmarshalableResult covers handler.go's json.Marshal
// failure branch when a tool returns a value that cannot be encoded.
func TestHandleCallToolUnmarshalableResult(t *testing.T) {
	h := &RequestHandler{Authorizer: allowAllAuthorizer(), Registry: NewToolRegistry()}
	err := h.Registry.RegisterHandler("nan_tool", func(ctx context.Context, params map[string]interface{}) (interface{}, error) {
		return math.NaN(), nil
	})
	if err != nil {
		t.Fatalf("register handler: %v", err)
	}

	req := climbReq("tools/call", map[string]interface{}{
		"name":      "nan_tool",
		"arguments": map[string]interface{}{},
	}, 2)
	resp := h.HandleRequest(climbConn(), req)

	if resp == nil {
		t.Fatal("expected response")
	}
	cr := climbCallResult(t, resp)
	if !cr.IsError {
		t.Error("expected isError=true for unmarshalable result")
	}
	if len(cr.Content) == 0 || !strings.Contains(cr.Content[0].Text, "failed to encode result") {
		t.Errorf("expected 'failed to encode result' error text, got %+v", cr.Content)
	}
}

// TestEvasionBelowThresholdLoggedNotBlocked covers handler.go's below-threshold
// evasion branch: sub-threshold evasion must be logged but the call allowed.
func TestEvasionBelowThresholdLoggedNotBlocked(t *testing.T) {
	logs := captureLogs(t)
	h := &RequestHandler{
		Authorizer:      allowAllAuthorizer(),
		Registry:        NewToolRegistry(),
		EvasionDetector: evasion.NewEvasionDetector(),
	}
	err := h.Registry.RegisterHandler("echo", func(ctx context.Context, params map[string]interface{}) (interface{}, error) {
		return params["message"], nil
	})
	if err != nil {
		t.Fatalf("register handler: %v", err)
	}

	// "aaaaaaa" trips repetitive_padding (severity 0.3) — below the 0.8 block
	// threshold, so the call must succeed and the detection must be logged.
	req := climbReq("tools/call", map[string]interface{}{
		"name":      "echo",
		"arguments": map[string]interface{}{"message": "aaaaaaa this is fine"},
	}, 3)
	resp := h.HandleRequest(climbConn(), req)

	if resp == nil {
		t.Fatal("expected response")
	}
	if resp.Error != nil {
		t.Fatalf("expected success, got error: %+v", resp.Error)
	}
	cr := climbCallResult(t, resp)
	if cr.IsError {
		t.Error("expected sub-threshold evasion not to block the call")
	}
	if len(cr.Content) == 0 || cr.Content[0].Text != "aaaaaaa this is fine" {
		t.Errorf("expected echo of input text, got %+v", cr.Content)
	}
	if logs.count("evasion detected (below threshold)") < 1 {
		t.Errorf("expected below-threshold evasion log entry; captured %d messages", len(logs.msgs))
	}
}

// ============================================================
// handler.go: resources, completions, pagination
// ============================================================

// TestHandleReadResourceNotFound covers handler.go's resource-read error
// branch: reading an unregistered URI returns an invalid-params error.
func TestHandleReadResourceNotFound(t *testing.T) {
	h := &RequestHandler{Authorizer: allowAllAuthorizer(), ResourceReg: NewResourceRegistry()}

	req := climbReq("resources/read", map[string]interface{}{"uri": "resource://missing"}, 4)
	resp := h.HandleRequest(climbConn(), req)

	if resp == nil {
		t.Fatal("expected response")
	}
	if resp.Error == nil {
		t.Fatal("expected error for missing resource")
	}
	if resp.Error.Code != ErrorInvalidParams {
		t.Errorf("expected code %d, got %d", ErrorInvalidParams, resp.Error.Code)
	}
	if !strings.Contains(resp.Error.Message, "resource not found") {
		t.Errorf("expected 'resource not found' message, got %q", resp.Error.Message)
	}
}

// TestHandleUnsubscribeEmptyURI covers handler.go's empty-uri validation in
// resources/unsubscribe.
func TestHandleUnsubscribeEmptyURI(t *testing.T) {
	h := &RequestHandler{Authorizer: allowAllAuthorizer()}

	req := climbReq("resources/unsubscribe", map[string]interface{}{"uri": ""}, 5)
	resp := h.HandleRequest(climbConn(), req)

	if resp == nil {
		t.Fatal("expected response")
	}
	if resp.Error == nil {
		t.Fatal("expected error for empty uri")
	}
	if !strings.Contains(resp.Error.Message, "uri is required") {
		t.Errorf("expected 'uri is required' message, got %q", resp.Error.Message)
	}
}

// climbCompletion extracts the completion object from a completion/complete
// response.
func climbCompletion(t *testing.T, resp *JSONRPCResponse) map[string]interface{} {
	t.Helper()
	if resp == nil {
		t.Fatal("expected response")
	}
	if resp.Error != nil {
		t.Fatalf("expected success, got error: %+v", resp.Error)
	}
	result, ok := resp.Result.(map[string]interface{})
	if !ok {
		t.Fatalf("expected map result, got %T", resp.Result)
	}
	completion, ok := result["completion"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected completion object, got %+v", result)
	}
	return completion
}

// TestPromptCompletionNilPromptRegistry covers handler.go's nil-PromptReg
// branch of completion/complete (ref/prompt): an empty completion is returned.
func TestPromptCompletionNilPromptRegistry(t *testing.T) {
	h := &RequestHandler{Authorizer: allowAllAuthorizer()}

	req := climbReq("completion/complete", map[string]interface{}{
		"ref":      map[string]interface{}{"type": "ref/prompt", "name": "missing-prompt"},
		"argument": map[string]interface{}{"name": "arg", "value": ""},
	}, 6)
	resp := h.HandleRequest(climbConn(), req)

	completion := climbCompletion(t, resp)
	if completion["total"] != 0 {
		t.Errorf("expected total=0, got %v", completion["total"])
	}
	if values, ok := completion["values"].([]interface{}); !ok || len(values) != 0 {
		t.Errorf("expected empty values, got %v", completion["values"])
	}
	if hasMore, ok := completion["hasMore"].(bool); !ok || hasMore {
		t.Errorf("expected hasMore=false, got %v", completion["hasMore"])
	}
}

// TestResourceCompletionNilResourceRegistry covers handler.go's nil-ResourceReg
// branch of completion/complete (ref/resource): an empty completion is returned.
func TestResourceCompletionNilResourceRegistry(t *testing.T) {
	h := &RequestHandler{Authorizer: allowAllAuthorizer()}

	req := climbReq("completion/complete", map[string]interface{}{
		"ref": map[string]interface{}{"type": "ref/resource", "uri": "res://missing"},
	}, 7)
	resp := h.HandleRequest(climbConn(), req)

	completion := climbCompletion(t, resp)
	if completion["total"] != 0 {
		t.Errorf("expected total=0, got %v", completion["total"])
	}
	if values, ok := completion["values"].([]interface{}); !ok || len(values) != 0 {
		t.Errorf("expected empty values, got %v", completion["values"])
	}
	if hasMore, ok := completion["hasMore"].(bool); !ok || hasMore {
		t.Errorf("expected hasMore=false, got %v", completion["hasMore"])
	}
}

// TestResourceCompletionCapsAt100 covers handler.go's completion cap: when
// more than 100 resources match, values are truncated to 100, the true total
// is preserved, and hasMore is set.
func TestResourceCompletionCapsAt100(t *testing.T) {
	reg := NewResourceRegistry()
	for i := 0; i < 101; i++ {
		uri := fmt.Sprintf("res://item/%03d", i)
		err := reg.Register(uri, "item", "test item", "text/plain",
			func(ctx context.Context, uri string) (*ResourceContent, error) {
				return &ResourceContent{URI: uri, MimeType: "text/plain"}, nil
			})
		if err != nil {
			t.Fatalf("register %s: %v", uri, err)
		}
	}

	h := &RequestHandler{Authorizer: allowAllAuthorizer(), ResourceReg: reg}
	req := climbReq("completion/complete", map[string]interface{}{
		"ref": map[string]interface{}{"type": "ref/resource", "uri": "res://"},
	}, 8)
	resp := h.HandleRequest(climbConn(), req)

	completion := climbCompletion(t, resp)
	values, ok := completion["values"].([]interface{})
	if !ok {
		t.Fatalf("expected values slice, got %T", completion["values"])
	}
	if len(values) != 100 {
		t.Errorf("expected values capped at 100, got %d", len(values))
	}
	if completion["total"] != 101 {
		t.Errorf("expected total=101, got %v", completion["total"])
	}
	if hasMore, ok := completion["hasMore"].(bool); !ok || !hasMore {
		t.Errorf("expected hasMore=true, got %v", completion["hasMore"])
	}
}

// TestValidateRequiredParamsSkipsNonStringEntries covers handler.go's
// validateRequiredParams branch that skips non-string entries in the
// schema's required array.
func TestValidateRequiredParamsSkipsNonStringEntries(t *testing.T) {
	reg := NewToolRegistry()
	schema := map[string]interface{}{
		"required": []interface{}{"valid_param", 42, true, nil},
	}
	if err := reg.Register("mixed_required", "test tool", 0, schema); err != nil {
		t.Fatalf("register: %v", err)
	}

	missing := validateRequiredParams(reg, "mixed_required", map[string]interface{}{})
	if len(missing) != 1 || missing[0] != "valid_param" {
		t.Errorf("expected [valid_param], got %v", missing)
	}
}

// TestParseCursorMalformedJSON covers handler.go's parseCursor branch that
// returns 0 when params cannot be unmarshalled.
func TestParseCursorMalformedJSON(t *testing.T) {
	if got := parseCursor(json.RawMessage(`{"cursor":`)); got != 0 {
		t.Errorf("expected 0 for malformed JSON, got %d", got)
	}
	if got := parseCursor(json.RawMessage(`not json at all`)); got != 0 {
		t.Errorf("expected 0 for non-JSON input, got %d", got)
	}
}

// TestPaginateResourcesClampsEnd covers handler.go's paginateResources end
// clamp when pageSize exceeds the number of resources.
func TestPaginateResourcesClampsEnd(t *testing.T) {
	resources := []Resource{
		{URI: "res://a", Name: "a"},
		{URI: "res://b", Name: "b"},
		{URI: "res://c", Name: "c"},
	}
	paged, next := paginateResources(resources, 0, 10)
	if len(paged) != 3 {
		t.Errorf("expected all 3 resources, got %d", len(paged))
	}
	if next != 0 {
		t.Errorf("expected next=0 (no more pages), got %d", next)
	}
}

// TestPaginatePromptsClampsEnd covers handler.go's paginatePrompts end clamp
// when pageSize exceeds the number of prompts.
func TestPaginatePromptsClampsEnd(t *testing.T) {
	prompts := []Prompt{{Name: "p1"}, {Name: "p2"}}
	paged, next := paginatePrompts(prompts, 0, 5)
	if len(paged) != 2 {
		t.Errorf("expected all 2 prompts, got %d", len(paged))
	}
	if next != 0 {
		t.Errorf("expected next=0 (no more pages), got %d", next)
	}
}
