// SPDX-License-Identifier: Apache-2.0
// IOC protocol-marker guard — expiry-aware detection over the vendored
// MCP-protocol-class subset, for tool-call / request payloads.
//
// Behavioral P0 doctrine: TELEMETRY-FIRST. The guard reports matches at
// monitor severity (structured log + audit entry); it never blocks
// unless the operator flips the enforce flag, and even then only
// blocking-tier (high severity) rows — the founder 2026-12-11
// adjudication made all medium rows MONITOR severity, alert-only,
// which enforce mode must not override.

package iocguard

import (
	"embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

//go:embed data/*.json
var dataFS embed.FS

// SubsetFile is the vendored subset's committed path (relative to this
// package) — the sync-guard test and scripts/iocguard-sync.sh target.
const SubsetFile = "data/mcp-protocol-subset-2026-12-11.json"

// Match is one detection on a payload.
type Match struct {
	Fingerprint string `json:"fingerprint"`
	Framework   string `json:"framework"`
	IOCType     string `json:"iocType"`
	Severity    string `json:"severity"`
	Value       string `json:"value"`
}

// BlockingTier reports whether a match carries blocking-tier severity
// (the platform severity convention: high rows are blocking tier;
// medium rows are MONITOR/alert-only by founder ruling and are never
// enforceable).
func (m Match) BlockingTier() bool {
	switch m.Severity {
	case "high", "critical":
		return true
	}
	return false
}

// Guard is the request-path detector. It is safe for concurrent use;
// the row set is immutable after load.
type Guard struct {
	sub      *Subset
	enforce  bool
	nowFn    func() time.Time
	expCache map[string]time.Time
	mu       sync.RWMutex
}

// Load reads the vendored subset from the embedded data copy.
func Load() (*Guard, error) {
	data, err := dataFS.ReadFile(SubsetFile)
	if err != nil {
		return nil, fmt.Errorf("iocguard: read vendored subset: %w", err)
	}
	sub, err := ParseSubset(data)
	if err != nil {
		return nil, err
	}
	return NewGuard(sub), nil
}

// NewGuard builds a guard over a decoded subset. Enforce defaults to
// off (monitor/telemetry only).
func NewGuard(sub *Subset) *Guard {
	return &Guard{
		sub:      sub,
		nowFn:    time.Now,
		expCache: make(map[string]time.Time),
	}
}

// SetEnforce toggles enforce mode (default off — telemetry-first).
func (g *Guard) SetEnforce(on bool) {
	g.mu.Lock()
	g.enforce = on
	g.mu.Unlock()
}

// now returns the guard's current time under the read lock.
func (g *Guard) now() time.Time {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.nowFn()
}

// Enforce reports whether enforce mode is on.
func (g *Guard) Enforce() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.enforce
}

// SetNow overrides the guard's clock (tests only).
func (g *Guard) SetNow(fn func() time.Time) {
	g.mu.Lock()
	g.nowFn = fn
	g.mu.Unlock()
}

// RowCount returns the vendored row count (expired rows included —
// they are evaluated at check time, not load time, so a long-running
// process time-boxes rows out correctly).
func (g *Guard) RowCount() int { return len(g.sub.Rows) }

// CountByFramework returns vendored rows per framework.
func (g *Guard) CountByFramework() map[string]int { return g.sub.countsByFramework() }

// expired reports whether a row's time-box has lapsed at time now.
func (g *Guard) expired(row Row, now time.Time) bool {
	if row.ExpiresAt == "" {
		return false // permanent until superseded
	}
	t, ok := g.expCache[row.ExpiresAt]
	if !ok {
		var err error
		t, err = time.Parse(time.RFC3339, row.ExpiresAt)
		if err != nil {
			// Unparseable expiry on an adjudicated row: fail closed for
			// detection (treat as expired, never silently enforce a row
			// whose time-box we cannot read). Monitor rows simply go
			// quiet; surface via the sync guard's schema checks.
			t = time.Time{}
		}
		g.expCache[row.ExpiresAt] = t
	}
	return !now.Before(t)
}

// CheckToolCall inspects a tools/call request: the tool name (exact
// protocol-key match) and the raw params payload.
func (g *Guard) CheckToolCall(toolName string, params json.RawMessage) []Match {
	var matches []Match
	seen := make(map[string]bool)
	add := func(more []Match) {
		for _, m := range more {
			if !seen[m.Fingerprint] {
				seen[m.Fingerprint] = true
				matches = append(matches, m)
			}
		}
	}
	now := g.now()
	for _, r := range g.sub.Rows {
		if g.expired(r, now) {
			continue
		}
		if strings.EqualFold(r.Value, toolName) {
			add([]Match{matchOf(r)})
		}
	}
	// Tool-name token match (protocol keys embedded in decorated names
	// such as the mcp__<server>__<tool> prefix some clients emit).
	add(g.CheckText(toolName))
	add(g.CheckText(string(params)))
	return matches
}

// CheckMessage inspects an arbitrary request payload (raw JSON-RPC
// message, tool arguments, header blob, etc.).
func (g *Guard) CheckMessage(data []byte) []Match {
	return g.CheckText(string(data))
}

// CheckText inspects a plain-text payload. Every non-expired row is
// matched exactly: protocol keys, headers, env-var names and agent
// tokens as whole delimited tokens; route/URI strings as contained
// paths. Expired rows are ignored.
func (g *Guard) CheckText(s string) []Match {
	if s == "" {
		return nil
	}
	low := strings.ToLower(s)
	now := g.now()
	var matches []Match
	for _, r := range g.sub.Rows {
		if g.expired(r, now) {
			continue
		}
		if rowPresent(r, low) {
			matches = append(matches, matchOf(r))
		}
	}
	return matches
}

func matchOf(r Row) Match {
	return Match{
		Fingerprint: r.Fingerprint,
		Framework:   r.Framework,
		IOCType:     r.IOCType,
		Severity:    r.Severity,
		Value:       r.Value,
	}
}

func isTokenChar(c byte) bool {
	return c == '_' || c == '-' ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9')
}

// rowPresent reports whether the (lowercased) row value occurs in the
// lowercased payload under the row type's match semantics:
//   - uri_string (route/URI rows): plain containment — paths inside
//     URLs are preceded by host characters by design;
//   - everything else (protocol keys, header names, env vars, agent
//     tokens, verbatim header strings): whole-token containment, so a
//     row only fires on the exact token, never as a substring of a
//     larger word — standard JSON-RPC/MCP vocabulary does not trip.
func rowPresent(r Row, low string) bool {
	v := strings.ToLower(r.Value)
	if v == "" {
		return false
	}
	if r.IOCType == "uri_string" {
		return strings.Contains(low, v)
	}
	for start := 0; ; {
		i := strings.Index(low[start:], v)
		if i < 0 {
			return false
		}
		i += start
		end := i + len(v)
		beforeOK := i == 0 || !isTokenChar(low[i-1])
		afterOK := end == len(low) || !isTokenChar(low[end])
		if beforeOK && afterOK {
			return true
		}
		start = end
	}
}
