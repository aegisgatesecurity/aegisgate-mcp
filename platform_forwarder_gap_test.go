// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate MCP — Platform Forwarder Gap-Closure Tests (task #8 Cluster A)
// =========================================================================
// Targets the largest first-party coverage gap file (platform_forwarder.go,
// 42 uncovered statements at baseline): Flush, StartHeartbeatLoop, String,
// Heartbeat error legs, ForwardBatch/ForwardContentScan guards, converter
// branches, and the URL/map helpers.
// =========================================================================

package mcpsecurity

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// invalidURL is guaranteed to fail url.Parse (missing scheme separator).
const invalidURL = "://invalid"

// ---------------------------------------------------------------------------
// Flush
// ---------------------------------------------------------------------------

func TestPFGapFlushEmptyBuffer(t *testing.T) {
	f := NewPlatformForwarder("https://platform.example.com/telemetry")
	if err := f.Flush(); err != nil {
		t.Fatalf("Flush on empty buffer: %v", err)
	}
}

func TestPFGapFlushSendsBufferedEvents(t *testing.T) {
	var mu sync.Mutex
	var got PlatformEventBatch
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		hits++
		_ = json.Unmarshal(body, &got)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	f := NewPlatformForwarder(srv.URL + "/telemetry")
	// Buffer events directly (same package), then flush.
	f.mu.Lock()
	f.buf = append(f.buf,
		PlatformEvent{ID: "e1", Source: PlatformSourceMCP, SchemaVersion: "v1", Timestamp: platformFixedTime},
		PlatformEvent{ID: "e2", Source: PlatformSourceMCP, SchemaVersion: "v1", Timestamp: platformFixedTime},
	)
	f.mu.Unlock()

	if err := f.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 1 {
		t.Fatalf("expected 1 platform hit, got %d", hits)
	}
	if len(got.Events) != 2 {
		t.Fatalf("expected 2 buffered events, got %d", len(got.Events))
	}
	if got.Source != PlatformSourceMCP || got.SchemaVersion != "v1" {
		t.Fatalf("unexpected batch envelope: %+v", got)
	}
	// Buffer must be drained after flush.
	f.mu.Lock()
	remaining := len(f.buf)
	f.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("buffer not drained after Flush: %d remain", remaining)
	}
}

func TestPFGapFlushTransportError(t *testing.T) {
	// Point at a closed server → sendBatchSync must surface the error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()

	f := NewPlatformForwarder(url + "/telemetry")
	f.mu.Lock()
	f.buf = append(f.buf, PlatformEvent{ID: "e1", Source: PlatformSourceMCP, SchemaVersion: "v1", Timestamp: platformFixedTime})
	f.mu.Unlock()

	if err := f.Flush(); err == nil {
		t.Fatal("Flush to dead server should return error")
	}
}

func TestPFGapFlushNon2xxRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	f := NewPlatformForwarder(srv.URL + "/telemetry")
	f.mu.Lock()
	f.buf = append(f.buf, PlatformEvent{ID: "e1", Source: PlatformSourceMCP, SchemaVersion: "v1", Timestamp: platformFixedTime})
	f.mu.Unlock()

	if err := f.Flush(); err == nil {
		t.Fatal("Flush against 500 should return error")
	}
}

// ---------------------------------------------------------------------------
// Forward guards (disabled / empty-findings legs)
// ---------------------------------------------------------------------------

func TestPFGapForwardBatchDisabled(t *testing.T) {
	f := NewPlatformForwarder("")
	if err := f.ForwardBatch(PlatformEventBatch{Events: []PlatformEvent{{ID: "x"}}}); err != nil {
		t.Fatalf("disabled ForwardBatch must be no-op, got %v", err)
	}
}

func TestPFGapForwardBatchInvalidURL(t *testing.T) {
	f := NewPlatformForwarder(invalidURL)
	err := f.ForwardBatch(PlatformEventBatch{Events: []PlatformEvent{{ID: "e1", Source: PlatformSourceMCP, SchemaVersion: "v1", Timestamp: platformFixedTime}}})
	if err == nil {
		t.Fatal("ForwardBatch with invalid URL should error")
	}
}

func TestPFGapForwardContentScanDisabledAndEmpty(t *testing.T) {
	// Disabled forwarder: no-op even with findings.
	disabled := NewPlatformForwarder("")
	disabled.ForwardContentScan("request", []Finding{{Pattern: &Pattern{Name: "p"}}}, false)

	// Enabled forwarder with zero findings: guard returns without sending.
	var hits int64
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	f := NewPlatformForwarder(srv.URL + "/telemetry")
	f.ForwardContentScan("request", nil, false)
	f.ForwardToolScreening("tool", nil, false)
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	got := hits
	mu.Unlock()
	if got != 0 {
		t.Fatalf("empty findings must not trigger platform send, got %d hits", got)
	}
}

// ---------------------------------------------------------------------------
// Heartbeat legs
// ---------------------------------------------------------------------------

func TestPFGapHeartbeatDisabled(t *testing.T) {
	f := NewPlatformForwarder("")
	res := f.Heartbeat()
	if res.Success {
		t.Fatal("disabled forwarder heartbeat must not succeed")
	}
	if res.Error != "platform forwarding disabled" {
		t.Fatalf("disabled heartbeat error mismatch: %q", res.Error)
	}
}

func TestPFGapHeartbeatSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/healthz" {
			t.Errorf("unexpected healthz path: %s", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer hb-key" {
			t.Errorf("missing bearer auth: %q", got)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f := NewPlatformForwarderWithAPIKey(srv.URL+"/telemetry", "hb-key")
	res := f.Heartbeat()
	if !res.Success {
		t.Fatalf("heartbeat should succeed: %+v", res)
	}
	if res.Error != "" {
		t.Fatalf("success heartbeat should have empty error, got %q", res.Error)
	}
}

func TestPFGapHeartbeatConnectError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()

	f := NewPlatformForwarder(url + "/telemetry")
	res := f.Heartbeat()
	if res.Success {
		t.Fatal("heartbeat to dead server must fail")
	}
	if !strings.Contains(res.Error, "connectivity check failed") {
		t.Fatalf("connect error leg not exercised: %q", res.Error)
	}
}

func TestPFGapHeartbeatNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	f := NewPlatformForwarder(srv.URL + "/telemetry")
	res := f.Heartbeat()
	if res.Success {
		t.Fatal("heartbeat against 503 must fail")
	}
	if res.Error != "HTTP 503" {
		t.Fatalf("non-2xx heartbeat error mismatch: %q", res.Error)
	}
}

func TestPFGapHeartbeatInvalidURL(t *testing.T) {
	// url.Parse rejects the scheme-less URL → request-creation-failed leg.
	f := NewPlatformForwarder(invalidURL)
	res := f.Heartbeat()
	if res.Success {
		t.Fatal("invalid URL heartbeat must fail")
	}
	if !strings.Contains(res.Error, "request creation failed") {
		t.Fatalf("request-creation leg not exercised: %q", res.Error)
	}
}

// ---------------------------------------------------------------------------
// StartHeartbeatLoop
// ---------------------------------------------------------------------------

func TestPFGapStartHeartbeatLoopEmitsResults(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f := NewPlatformForwarder(srv.URL + "/telemetry")
	ctx, cancel := context.WithCancel(context.Background())
	ch := f.StartHeartbeatLoop(ctx, 10*time.Millisecond)

	// First result must arrive; then cancel and expect the channel to close.
	select {
	case res := <-ch:
		if !res.Success {
			t.Fatalf("loop heartbeat should succeed: %+v", res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no heartbeat result within 5s")
	}

	cancel()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case _, open := <-ch:
			if !open {
				return // channel closed → loop exited
			}
			// drain any buffered result
		case <-deadline:
			t.Fatal("heartbeat loop did not close after context cancel")
		}
	}
}

func TestPFGapStartHeartbeatLoopCancelledBeforeFirstTick(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f := NewPlatformForwarder(srv.URL + "/telemetry")
	ctx, cancel := context.WithCancel(context.Background())
	ch := f.StartHeartbeatLoop(ctx, time.Hour) // won't tick before cancel
	cancel()

	select {
	case _, open := <-ch:
		if open {
			t.Fatal("expected closed channel after cancel, got open")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not terminate after immediate cancel")
	}
}

func TestPFGapStartHeartbeatLoopEmitsFailures(t *testing.T) {
	// Dead server → loop must deliver failure results (FAILED log leg).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()

	f := NewPlatformForwarder(url + "/telemetry")
	ctx, cancel := context.WithCancel(context.Background())
	ch := f.StartHeartbeatLoop(ctx, 10*time.Millisecond)

	select {
	case res := <-ch:
		if res.Success {
			t.Fatal("loop heartbeat against dead server must fail")
		}
		if res.Error == "" {
			t.Fatal("failed heartbeat must carry an error message")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no failure heartbeat within 5s")
	}
	cancel()
}

// ---------------------------------------------------------------------------
// String
// ---------------------------------------------------------------------------

func TestPFGapStringDisabled(t *testing.T) {
	f := NewPlatformForwarder("")
	if s := f.String(); s != "platform forwarding disabled" {
		t.Fatalf("unexpected disabled string: %q", s)
	}
}

func TestPFGapStringEnabled(t *testing.T) {
	f := NewPlatformForwarder("https://platform.example.com:8443/api/v1/telemetry?secret=***")
	s := f.String()
	if !strings.Contains(s, "platform.example.com") {
		t.Fatalf("enabled String() should name the host: %q", s)
	}
	// Masked form must not leak the query string.
	if strings.Contains(s, "secret=***") {
		t.Fatalf("String() leaks query secret: %q", s)
	}
}

// ---------------------------------------------------------------------------
// sendEvent error leg (goroutine, log-only — exercise without panic)
// ---------------------------------------------------------------------------

func TestPFGapSendEventLogsTransportError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()

	f := NewPlatformForwarder(url + "/telemetry")
	f.ForwardToolScreening("tool", []ToolCodeFinding{{RuleName: "r", Category: CatDangerousFunction, Severity: SeverityHigh}}, true)
	f.ForwardContentScan("request", []Finding{{Pattern: &Pattern{Name: "p", Category: CatPrompt, Severity: SeverityHigh}}}, false)
	// Give goroutines time to run; the test passes if nothing panics.
	time.Sleep(200 * time.Millisecond)
}

// ---------------------------------------------------------------------------
// Converter branches
// ---------------------------------------------------------------------------

func TestPFGapContentScanToEventSkipsNilPattern(t *testing.T) {
	findings := []Finding{
		{Pattern: nil, Match: "x"},
		{Pattern: &Pattern{Name: "real", Category: CatPrompt, Severity: SeverityHigh, Description: "d"}, Match: "y"},
	}
	ev := contentScanToEvent("request", findings, true, "v9", platformFixedTime)
	if ev.TotalDetections != 1 {
		t.Fatalf("nil-Pattern finding should be skipped, got %d detections", ev.TotalDetections)
	}
	if ev.Direction != PlatformDirRequest {
		t.Fatalf("direction mismatch: %q", ev.Direction)
	}
	if ev.Action != "blocked" {
		t.Fatalf("blocked action mismatch: %q", ev.Action)
	}
	if !ev.Blocked {
		t.Fatal("blocked flag should be set")
	}
	if len(ev.Findings) != 1 || ev.Findings[0].RuleID != "real" {
		t.Fatalf("unexpected findings: %+v", ev.Findings)
	}
	if len(ev.Rules) != 1 || ev.Rules[0] != "real" {
		t.Fatalf("unexpected rules: %+v", ev.Rules)
	}
	if len(ev.Categories) != 1 || ev.Categories[0] != string(CatPrompt) {
		t.Fatalf("unexpected categories: %+v", ev.Categories)
	}
	if len(ev.Severities) != 1 || ev.Severities[0] != "high" {
		t.Fatalf("unexpected severities: %+v", ev.Severities)
	}
	if ev.SourceVersion != "v9" {
		t.Fatalf("source version mismatch: %q", ev.SourceVersion)
	}
}

func TestPFGapContentScanToEventWarnedResponse(t *testing.T) {
	findings := []Finding{{Pattern: &Pattern{Name: "p", Category: CatPII, Severity: SeverityMedium}}}
	ev := contentScanToEvent("response", findings, false, "v1", platformFixedTime)
	if ev.Action != "warned" {
		t.Fatalf("unblocked action should be warned, got %q", ev.Action)
	}
	if ev.Blocked {
		t.Fatal("blocked flag should be false")
	}
	if ev.Direction != PlatformDirResponse {
		t.Fatalf("direction mismatch: %q", ev.Direction)
	}
}

func TestPFGapToolScreeningToEventBlockedAction(t *testing.T) {
	findings := []ToolCodeFinding{
		{RuleName: "r1", Category: CatDangerousFunction, Severity: SeverityHigh, Message: "m", Line: 1, Column: 2},
	}
	ev := toolScreeningToEvent("tool", findings, true, "v1", platformFixedTime)
	if ev.Action != "blocked" || !ev.Blocked {
		t.Fatalf("blocked event mismatch: %+v", ev)
	}
	if ev.TotalDetections != 1 {
		t.Fatalf("detections mismatch: %d", ev.TotalDetections)
	}
	if ev.Direction != PlatformDirRealtime {
		t.Fatalf("direction mismatch: %q", ev.Direction)
	}
	if ev.Artifact != "tool" {
		t.Fatalf("artifact mismatch: %q", ev.Artifact)
	}
	if len(ev.Categories) != 1 || ev.Categories[0] != string(CatDangerousFunction) {
		t.Fatalf("categories mismatch: %+v", ev.Categories)
	}
	if len(ev.Findings) != 1 || ev.Findings[0].Line != 1 || ev.Findings[0].Column != 2 {
		t.Fatalf("finding position mismatch: %+v", ev.Findings)
	}
}

func TestPFGapToolScreeningToEventFlaggedAction(t *testing.T) {
	ev := toolScreeningToEvent("tool", []ToolCodeFinding{{RuleName: "r", Category: CatXSS, Severity: SeverityLow}}, false, "v1", platformFixedTime)
	if ev.Action != "flagged" || ev.Blocked {
		t.Fatalf("flagged event mismatch: %+v", ev)
	}
}

// ---------------------------------------------------------------------------
// Helpers: maskPlatformURL / platformHealthzURL / mapKeysStr
// ---------------------------------------------------------------------------

func TestPFGapMaskPlatformURLInvalid(t *testing.T) {
	if got := maskPlatformURL(invalidURL); got != "[invalid-url]" {
		t.Fatalf("invalid URL mask mismatch: %q", got)
	}
}

func TestPFGapMaskPlatformURLStripsUserInfoAndQuery(t *testing.T) {
	got := maskPlatformURL("https://user:pass@platform.example.com:8443/api?token=***")
	if got != "https://platform.example.com/..." {
		t.Fatalf("mask mismatch: %q", got)
	}
}

func TestPFGapPlatformHealthzURLInvalid(t *testing.T) {
	if got := platformHealthzURL(invalidURL); got != invalidURL {
		t.Fatalf("invalid healthz URL should pass through, got %q", got)
	}
}

func TestPFGapPlatformHealthzURLRewritesPath(t *testing.T) {
	got := platformHealthzURL("https://platform.example.com:8443/some/deep/path?q=1")
	if got != "https://platform.example.com:8443/api/v1/healthz?q=1" {
		t.Fatalf("healthz URL mismatch: %q", got)
	}
}

func TestPFGapMapKeysStrEmpty(t *testing.T) {
	if got := mapKeysStr(map[string]struct{}{}); got != nil {
		t.Fatalf("empty map should yield nil, got %+v", got)
	}
	if got := mapKeysStr(nil); got != nil {
		t.Fatalf("nil map should yield nil, got %+v", got)
	}
}

func TestPFGapMapKeysStrSetMembership(t *testing.T) {
	m := map[string]struct{}{"b": {}, "a": {}, "c": {}}
	got := mapKeysStr(m)
	if len(got) != 3 {
		t.Fatalf("expected 3 keys, got %+v", got)
	}
	set := map[string]bool{}
	for _, k := range got {
		set[k] = true
	}
	for _, want := range []string{"a", "b", "c"} {
		if !set[want] {
			t.Fatalf("missing key %q in %+v", want, got)
		}
	}
}

// ---------------------------------------------------------------------------
// SetVersion reflected in forwarded events
// ---------------------------------------------------------------------------

func TestPFGapSetVersionReflectedInEvents(t *testing.T) {
	var mu sync.Mutex
	var got PlatformEventBatch
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		_ = json.Unmarshal(body, &got)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	f := NewPlatformForwarder(srv.URL + "/telemetry")
	f.SetVersion("v2.3.4")
	f.ForwardToolScreening("t", []ToolCodeFinding{{RuleName: "r", Category: CatDangerousFunction, Severity: SeverityHigh}}, false)

	deadline := time.After(5 * time.Second)
	for {
		mu.Lock()
		n := len(got.Events)
		mu.Unlock()
		if n > 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("no forwarded event within 5s")
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if got.Events[0].SourceVersion != "v2.3.4" {
		t.Fatalf("SourceVersion mismatch: %q", got.Events[0].SourceVersion)
	}
}
