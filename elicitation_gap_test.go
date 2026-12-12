// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate MCP — elicitation.go Gap-Closure Tests (task #9 Cluster B)
// =========================================================================
// Targets the 9 uncovered statements in elicitation.go identified by the
// coverage profile (2026-12-12). All legs are reachable through the
// package-internal API; no exemptions, no skips — assertion-based tests only.
//
// COVERED BY THIS FILE:
//   - 95          resolve() full-channel default leg (response dropped)
//     → TestElicGapResolveFullChannelDropsResponse
//   - 116         cancelAll() full-channel default leg
//     → TestElicGapCancelAllFullChannelDrops
//   - 192-193     parseElicitationResponse marshal-failure leg
//     → TestElicGapParseResponseUnmarshalableResult
//   - 229-232     isElicitationResponse json.Number legs (valid + invalid)
//     → TestElicGapIsElicitationResponseJSONNumber
//   - 245-246     handleElicitationResponse nil guards
//     → TestElicGapHandleElicitationResponseNilGuards
//   - 256-261     handleElicitationResponse json.Number + default-ID legs
//     → TestElicGapHandleElicitationResponseNumberAndDefaultID

package mcpsecurity

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestElicGapResolveFullChannelDropsResponse covers the default leg of
// resolve()'s send select (elicitation.go:95): when the buffered response
// channel is already full (waiter timed out and was removed from pending
// concurrently, or a value was pre-buffered), resolve must still report
// success and drop the response rather than block forever.
func TestElicGapResolveFullChannelDropsResponse(t *testing.T) {
	reg := NewElicitationRegistry(time.Second)
	id, ch := reg.register()

	// Fill the 1-buffer channel so resolve's send hits the default leg.
	first := elicitationResponse{result: &ElicitationResult{Action: "accept"}}
	ch <- first

	if !reg.resolve(id, elicitationResponse{result: &ElicitationResult{Action: "decline"}}) {
		t.Fatal("resolve returned false; want true (pending entry existed)")
	}
	if reg.pendingCount() != 0 {
		t.Errorf("pending count after resolve = %d, want 0", reg.pendingCount())
	}

	// The dropped response must not be visible; the original value is.
	got := <-ch
	if got.result == nil || got.result.Action != "accept" {
		t.Errorf("delivered action = %v, want %q (second response should have been dropped)", got.result, "accept")
	}
	select {
	case extra := <-ch:
		t.Fatalf("unexpected extra response delivered: %+v", extra)
	default:
	}
}

// TestElicGapCancelAllFullChannelDrops covers the default leg of
// cancelAll()'s send select (elicitation.go:116): cancelling must not
// block on a full channel; the pre-buffered value survives, the cancel
// error is dropped.
func TestElicGapCancelAllFullChannelDrops(t *testing.T) {
	reg := NewElicitationRegistry(time.Second)
	_, ch := reg.register()

	// Fill the buffer so cancelAll's send hits the default leg.
	ch <- elicitationResponse{result: &ElicitationResult{Action: "accept"}}

	reg.cancelAll(errors.New("gap-shutdown"))

	if reg.pendingCount() != 0 {
		t.Errorf("pending count after cancelAll = %d, want 0", reg.pendingCount())
	}
	got := <-ch
	if got.result == nil || got.result.Action != "accept" {
		t.Errorf("delivered action = %v, want %q (cancel error should have been dropped)", got.result, "accept")
	}
	if got.err != nil {
		t.Errorf("delivered err = %v, want nil (cancelAll send was dropped)", got.err)
	}
}

// TestElicGapParseResponseUnmarshalableResult covers the marshal-failure
// leg of parseElicitationResponse (elicitation.go:192-193): a result value
// that json.Marshal cannot encode (here: a channel) must yield the
// "invalid response result type" error, not a panic or silent nil.
func TestElicGapParseResponseUnmarshalableResult(t *testing.T) {
	resp := &JSONRPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      1,
		Result:  make(chan int),
	}
	result, err := parseElicitationResponse(resp)
	if err == nil {
		t.Fatal("expected error for unmarshalable result type, got nil")
	}
	if result != nil {
		t.Errorf("result = %+v, want nil on error", result)
	}
	if !strings.Contains(err.Error(), "invalid response result type") {
		t.Errorf("err = %q, want it to contain %q", err.Error(), "invalid response result type")
	}
}

// TestElicGapIsElicitationResponseJSONNumber covers the json.Number case
// of isElicitationResponse (elicitation.go:229-232): a numeric JSON number
// matching a pending request matches; one that does not parse, or does not
// match a pending ID, does not.
func TestElicGapIsElicitationResponseJSONNumber(t *testing.T) {
	reg := NewElicitationRegistry(time.Second)
	id, _ := reg.register() // first ID is 1
	if id != 1 {
		t.Fatalf("first registered ID = %d, want 1", id)
	}

	if !reg.isElicitationResponse(json.Number("1")) {
		t.Error("isElicitationResponse(json.Number matching pending) = false, want true")
	}
	if reg.isElicitationResponse(json.Number("999")) {
		t.Error("isElicitationResponse(json.Number not pending) = true, want false")
	}
	if reg.isElicitationResponse(json.Number("not-a-number")) {
		t.Error("isElicitationResponse(unparseable json.Number) = true, want false")
	}
}

// TestElicGapHandleElicitationResponseNilGuards covers the nil guards of
// handleElicitationResponse (elicitation.go:245-246): nil response and
// nil-ID response must be rejected without touching the registry.
func TestElicGapHandleElicitationResponseNilGuards(t *testing.T) {
	reg := NewElicitationRegistry(time.Second)
	reg.register()

	if reg.handleElicitationResponse(nil) {
		t.Error("handleElicitationResponse(nil) = true, want false")
	}
	if reg.handleElicitationResponse(&JSONRPCResponse{ID: nil}) {
		t.Error("handleElicitationResponse(nil ID) = true, want false")
	}
	if reg.pendingCount() != 1 {
		t.Errorf("pending count = %d, want 1 (nil guards must not consume)", reg.pendingCount())
	}
}

// TestElicGapHandleElicitationResponseNumberAndDefaultID covers the
// json.Number and default-ID legs of handleElicitationResponse
// (elicitation.go:256-261): a valid numeric ID consumes the pending
// request and delivers the parsed result; an unparseable number or an
// unsupported ID type (string) is rejected.
func TestElicGapHandleElicitationResponseNumberAndDefaultID(t *testing.T) {
	reg := NewElicitationRegistry(time.Second)
	id, ch := reg.register()
	if id != 1 {
		t.Fatalf("first registered ID = %d, want 1", id)
	}

	// Valid json.Number ID: consumed and delivered.
	resp := &JSONRPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      json.Number("1"),
		Result:  map[string]interface{}{"action": "accept", "content": map[string]interface{}{"k": "v"}},
	}
	if !reg.handleElicitationResponse(resp) {
		t.Fatal("handleElicitationResponse(json.Number pending ID) = false, want true")
	}
	got := <-ch
	if got.err != nil {
		t.Fatalf("unexpected error delivered: %v", got.err)
	}
	if got.result == nil || got.result.Action != "accept" {
		t.Errorf("delivered result = %+v, want action %q", got.result, "accept")
	}
	if reg.pendingCount() != 0 {
		t.Errorf("pending count = %d, want 0 after consumption", reg.pendingCount())
	}

	// Unparseable json.Number ID: rejected.
	if reg.handleElicitationResponse(&JSONRPCResponse{ID: json.Number("abc")}) {
		t.Error("handleElicitationResponse(unparseable json.Number) = true, want false")
	}
	// Unsupported ID type (string): default leg rejects.
	if reg.handleElicitationResponse(&JSONRPCResponse{ID: "1"}) {
		t.Error("handleElicitationResponse(string ID) = true, want false")
	}
}
