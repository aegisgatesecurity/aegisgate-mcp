package mcpsecurity

// Manual lane (harness single-shot failed 3x on this file: wrong package name,
// then fantasy NewGuardrails constructor). Written against the REAL API:
// NewGuardrailMiddleware(*GuardrailConfig, *ToolRegistry) and the unexported
// getOrCreateToolCount/checkToolRateLimit methods, exercised in-package.

import (
	"sync/atomic"
	"testing"
	"time"
)

func newDrainGuardrails(tb testing.TB) *GuardrailMiddleware {
	tb.Helper()
	return NewGuardrailMiddleware(DefaultGuardrailConfig(), NewToolRegistry())
}

func TestDrainGetOrCreateToolCountCreatesAndReuses(t *testing.T) {
	g := newDrainGuardrails(t)
	state := g.getOrCreateSession("sess-drain-1", nil)

	c1 := g.getOrCreateToolCount(state, "tool-a")
	if c1 == nil {
		t.Fatal("getOrCreateToolCount = nil, want a counter")
	}
	atomic.AddInt64(c1, 3)

	// Second call must return the SAME counter (existing-count path).
	c2 := g.getOrCreateToolCount(state, "tool-a")
	if c2 != c1 {
		t.Fatalf("getOrCreateToolCount returned different pointers: %p vs %p", c2, c1)
	}
	if got := atomic.LoadInt64(c2); got != 3 {
		t.Fatalf("counter = %d, want 3 (shared counter mutated)", got)
	}

	// A different tool gets its own counter (create path, isolation).
	c3 := g.getOrCreateToolCount(state, "tool-b")
	if c3 == c1 {
		t.Fatal("different tool returned the same counter, want per-tool isolation")
	}
	if got := atomic.LoadInt64(c3); got != 0 {
		t.Fatalf("new tool counter = %d, want 0", got)
	}

	// Nil map gets initialized lazily (create path on zero-valued state).
	fresh := &sessionState{}
	c4 := g.getOrCreateToolCount(fresh, "tool-c")
	if c4 == nil || atomic.LoadInt64(c4) != 0 {
		t.Fatalf("lazy init failed: %v", c4)
	}
}

func TestDrainCheckToolRateLimit(t *testing.T) {
	g := newDrainGuardrails(t)

	// First call creates the bucket and allows.
	if !g.checkToolRateLimit("sess-drain-2", "tool-x", 2) {
		t.Fatal("first call denied, want allow (bucket created with capacity-1)")
	}
	// Second call: bucket at capacity 2 started with 1 token, this spends it.
	if !g.checkToolRateLimit("sess-drain-2", "tool-x", 2) {
		t.Fatal("second call denied, want allow (last token)")
	}
	// Third call: bucket empty (no elapsed time) — deny.
	if g.checkToolRateLimit("sess-drain-2", "tool-x", 2) {
		t.Fatal("third call allowed, want deny at exhausted bucket")
	}

	// Per-session isolation: same tool name, different session, still allowed.
	if !g.checkToolRateLimit("sess-drain-3", "tool-x", 2) {
		t.Fatal("different session denied, want per-session isolation")
	}

	// Per-tool isolation: same session, different tool, allowed.
	if !g.checkToolRateLimit("sess-drain-2", "tool-y", 2) {
		t.Fatal("different tool denied, want per-tool isolation")
	}

	// Refill: forge a full bucket from the past so elapsed-time refill
	// restores tokens and the call is allowed again.
	g.mu.Lock()
	b := g.toolBuckets["sess-drain-2"]["tool-x"]
	b.tokens = 0
	b.lastRefillTime = time.Now().Add(-time.Hour) // 1h elapsed at 2 rpm → full refill
	g.mu.Unlock()
	if !g.checkToolRateLimit("sess-drain-2", "tool-x", 2) {
		t.Fatal("call after refill window denied, want allow (tokens refilled)")
	}
}
