// SPDX-License-Identifier: Apache-2.0
// iocguard detection tests: real adversary rows detected, expired rows
// ignored, benign MCP traffic (standard JSON-RPC/MCP vocabulary) NOT
// flagged.

package iocguard

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func mustLoad(t *testing.T) *Guard {
	t.Helper()
	g, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return g
}

// row finds a row by exact value (test aid).
func (s *Subset) row(value string) (Row, bool) {
	for _, r := range s.Rows {
		if r.Value == value {
			return r, true
		}
	}
	return Row{}, false
}

func TestVendoredSubsetShape(t *testing.T) {
	g := mustLoad(t)
	if got := g.RowCount(); got != 350 {
		t.Fatalf("subset row count = %d, want 350", got)
	}
	fw := g.CountByFramework()
	if fw["hexstrike"] != 329 || fw["loop"] != 18 || fw["strix"] != 3 {
		t.Fatalf("framework counts = %v, want hexstrike=329 loop=18 strix=3", fw)
	}
	// The 150 @mcp.tool names and 156 @app.route paths must both be
	// present in the vendored copy (the extra @mcp.tool mention is the
	// hexstrike_mcp.py file-path row citing its own registration).
	var tool, route int
	for _, r := range g.sub.Rows {
		if strings.Contains(r.Context, "@mcp.tool") {
			tool++
		}
		if strings.Contains(r.Context, "@app.route") {
			route++
		}
	}
	if tool != 151 {
		t.Fatalf("@mcp.tool rows = %d, want 151 (150 tool names + hexstrike_mcp.py file row)", tool)
	}
	if route != 156 {
		t.Fatalf("@app.route rows = %d, want 156", route)
	}
	var pk, uri int
	for _, r := range g.sub.Rows {
		switch r.IOCType {
		case "protocol_key":
			pk++
		case "uri_string":
			uri++
		}
	}
	if pk != 165 { // 150 hexstrike tool names + 15 loop graphd keys
		t.Fatalf("protocol_key rows = %d, want 165", pk)
	}
	if uri != 159 { // 156 hexstrike routes + 2 loop lease URIs + 1 strix billing route
		t.Fatalf("uri_string rows = %d, want 159", uri)
	}
}

func TestHexstrikeToolNameDetected(t *testing.T) {
	g := mustLoad(t)
	// Real @mcp.tool row from the vendored subset.
	matches := g.CheckToolCall("ai_generate_payload", json.RawMessage(`{"target":"example.test"}`))
	if len(matches) == 0 {
		t.Fatal("hexstrike @mcp.tool name not detected")
	}
	var found bool
	for _, m := range matches {
		if m.Framework == "hexstrike" && m.IOCType == "protocol_key" && m.Value == "ai_generate_payload" {
			found = true
			if !m.BlockingTier() {
				t.Fatalf("high-severity row reported non-blocking: %+v", m)
			}
		}
	}
	if !found {
		t.Fatalf("expected hexstrike protocol_key match, got %+v", matches)
	}
}

func TestLoopProtocolKeyDetected(t *testing.T) {
	g := mustLoad(t)
	// Real graphd MCP protocol key from the vendored subset.
	matches := g.CheckText(`{"name":"search_graph","arguments":{"query":"assets"}}`)
	if len(matches) != 1 {
		t.Fatalf("loop protocol key matches = %d (%+v), want 1", len(matches), matches)
	}
	m := matches[0]
	if m.Framework != "loop" || m.IOCType != "protocol_key" || m.Value != "search_graph" {
		t.Fatalf("unexpected match: %+v", m)
	}
}

func TestLoopToolTokenHeaderDetected(t *testing.T) {
	g := mustLoad(t)
	matches := g.CheckMessage([]byte("POST /api/leases/check HTTP/1.1\r\nX-Loop-Tool-Token: abc123\r\n\r\n"))
	found := false
	for _, m := range matches {
		if m.Framework == "loop" && m.Value == "X-Loop-Tool-Token" {
			found = true
		}
	}
	if !found {
		t.Fatalf("X-Loop-Tool-Token not detected: %+v", matches)
	}
}

func TestStrixHeaderAndRouteDetected(t *testing.T) {
	g := mustLoad(t)
	matches := g.CheckText(`{"url":"https://app.strix.ai/api/v1/billing/topup","headers":{"X-Strix-Workspace":"ws"}}`)
	var hdr, route bool
	for _, m := range matches {
		switch m.Value {
		case "X-Strix-Workspace":
			hdr = true
		case "/api/v1/billing/topup":
			route = true
		}
	}
	if !hdr || !route {
		t.Fatalf("strix matches: hdr=%v route=%v (%+v)", hdr, route, matches)
	}
}

func TestExpiredRowIgnored(t *testing.T) {
	g := mustLoad(t)
	// A real time-boxed row from the vendored subset (30-day box,
	// expiresAt 2027-01-10 by the founder 2026-12-11 ruling).
	var expRow Row
	found := false
	for _, r := range g.sub.Rows {
		if r.ExpiresAt != "" {
			expRow, found = r, true
			break
		}
	}
	if !found {
		t.Fatal("no time-boxed row in subset — expiry semantics untestable")
	}
	if got := g.CheckText(expRow.Value); len(got) != 1 {
		t.Fatalf("unexpired time-boxed row should match, got %+v", got)
	}
	// After its time-box lapses, the row goes quiet.
	g.SetNow(func() time.Time { return time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC) })
	if got := g.CheckText(expRow.Value); len(got) != 0 {
		t.Fatalf("expired row must be ignored, got %+v", got)
	}
	if got := g.CheckToolCall(expRow.Value, nil); len(got) != 0 {
		t.Fatalf("expired row must be ignored in tool-call checks, got %+v", got)
	}
	// Permanent rows keep matching after the clock moves.
	if got := g.CheckText("search_graph"); len(got) != 1 {
		t.Fatalf("permanent row stopped matching after unrelated expiry, got %+v", got)
	}
}

// benignTraffic is standard, benign MCP / JSON-RPC 2.0 traffic: the
// protocol vocabulary, common tool names, ordinary file paths, env
// config, ports and progress tokens. NONE of it may trip the guard.
var benignTraffic = []string{
	`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"example-client","version":"1.0"},"capabilities":{}}}`,
	`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/home/user/notes.md"},"_meta":{"progressToken":17}}}`,
	`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_code","arguments":{"query":"func main","glob":"*.go","max_results":25}}}`,
	`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"http_fetch","arguments":{"url":"https://api.example.com/v1/status","method":"GET"}}}`,
	`{"jsonrpc":"2.0","id":6,"method":"prompts/get","params":{"name":"code_review","arguments":{"language":"go"}}}`,
	`{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"file:///home/user/report.txt"}}`,
	`{"jsonrpc":"2.0","id":8,"result":{"content":[{"type":"text","text":"done"}],"isError":false}}`,
	`{"serverInfo":{"name":"example-mcp-server","version":"2.1.0"},"capabilities":{"tools":{},"prompts":{},"resources":{}}}`,
	`{"env":{"PATH":"/usr/local/bin","HOME":"/home/user","PORT":"8080","DEBUG":"false","LOG_LEVEL":"info"}}`,
	`{"tool":"system_info","arguments":{"verbose":true,"timeout_ms":5000}}`,
	`{"graph":{"nodes":[{"id":"n1","label":"service-a"},{"id":"n2","label":"service-b"}],"edges":[{"from":"n1","to":"n2"}],"version":3}}`,
	`{"lease":{"id":"job-42","renew_at":"2026-12-12T00:00:00Z","state":"active"},"outputs":["build.log"]}`,
	`{"intent":"summarize the meeting notes","todolist":["read file","write summary"],"assets":["calendar"]}`,
	`User-Agent: example-mcp-client/1.0
Accept: application/json
X-Request-Id: 7f3a`,
}

func TestBenignMCPTrafficNotFlagged(t *testing.T) {
	g := mustLoad(t)
	for i, msg := range benignTraffic {
		if got := g.CheckMessage([]byte(msg)); len(got) != 0 {
			t.Fatalf("benign traffic #%d flagged: %+v\npayload: %s", i, got, msg)
		}
	}
	for _, name := range []string{"read_file", "write_file", "search_code", "tools/list", "initialize", "ping"} {
		if got := g.CheckToolCall(name, json.RawMessage(`{"path":"/home/user/data.csv"}`)); len(got) != 0 {
			t.Fatalf("benign tool call %q flagged: %+v", name, got)
		}
	}
}

func TestTokenBoundariesPreventSubstringFUD(t *testing.T) {
	g := mustLoad(t)
	// A protocol-key row must NOT fire as a substring of a larger word.
	if got := g.CheckText("my_search_graph_v2_tool"); len(got) != 0 {
		t.Fatalf("substring false positive: %+v", got)
	}
	if got := g.CheckText("re-search_graphing"); len(got) != 0 {
		t.Fatalf("substring false positive: %+v", got)
	}
	// The exact token does fire.
	if got := g.CheckText("call search_graph now"); len(got) != 1 {
		t.Fatalf("exact token not matched: %+v", got)
	}
}

func TestEnforceDefaultsOffAndTierSemantics(t *testing.T) {
	g := mustLoad(t)
	if g.Enforce() {
		t.Fatal("enforce must default to off (telemetry-first)")
	}
	g.SetEnforce(true)
	if !g.Enforce() {
		t.Fatal("SetEnforce(true) ignored")
	}
	// Medium rows stay monitor-only even in enforce mode (founder
	// 2026-12-11 ruling: mediums are alert-only).
	med := Match{Severity: "medium"}
	if med.BlockingTier() {
		t.Fatal("medium must not be blocking tier")
	}
	if !(Match{Severity: "high"}).BlockingTier() {
		t.Fatal("high must be blocking tier")
	}
	g.SetEnforce(false)
}

func TestExtractAndParseRoundTrip(t *testing.T) {
	data, err := readEmbeddedSubset()
	if err != nil {
		t.Fatalf("read embedded subset: %v", err)
	}
	sub, err := ParseSubset(data)
	if err != nil {
		t.Fatalf("ParseSubset: %v", err)
	}
	out, err := Marshal(sub)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if string(out) != string(data) {
		t.Fatal("Marshal(ParseSubset(data)) is not byte-identical to the vendored copy")
	}
	if !sub.Equal(sub) {
		t.Fatal("subset not equal to itself")
	}
	other := *sub
	other.RowCount++
	if sub.Equal(&other) {
		t.Fatal("Equal ignored RowCount drift")
	}
	other = *sub
	other.Rows = other.Rows[:0]
	if sub.Equal(&other) {
		t.Fatal("Equal ignored row drift")
	}
}

func TestParseSubsetRejectsBadInput(t *testing.T) {
	if _, err := ParseSubset([]byte("not json")); err == nil {
		t.Fatal("ParseSubset accepted invalid JSON")
	}
	if _, err := ParseSubset([]byte(`{"rowCount":0,"rows":[]}`)); err == nil {
		t.Fatal("ParseSubset accepted empty rows")
	}
	if _, err := ParseSubset([]byte(`{"rowCount":3,"rows":[{"value":"a"},{"value":"b"}]}`)); err == nil {
		t.Fatal("ParseSubset accepted rowCount mismatch")
	}
}

func TestExtractSubsetRejectsBadBundle(t *testing.T) {
	if _, err := ExtractSubset([]byte("nope")); err == nil {
		t.Fatal("ExtractSubset accepted invalid JSON")
	}
	if _, err := ExtractSubset([]byte(`{"attestations":[]}`)); err == nil {
		t.Fatal("ExtractSubset accepted empty attestations")
	}
	// count/attestation mismatch must fail.
	bad := `{"count":5,"attestations":[{"fingerprint":"f1","instanceId":"aegisgate-adjudicated-20261211-003","iocType":"protocol_key","severity":"high","value":"x","context":"hexstrike"}]}`
	if _, err := ExtractSubset([]byte(bad)); err == nil {
		t.Fatal("ExtractSubset accepted count mismatch")
	}
	// A bundle whose rows select nothing must fail.
	none := `{"count":1,"attestations":[{"fingerprint":"f1","iocType":"sha256","severity":"high","value":"aa","context":"unrelated"}]}`
	if _, err := ExtractSubset([]byte(none)); err == nil {
		t.Fatal("ExtractSubset accepted a zero-row extraction")
	}
}

func TestExtractSubsetSelectionRules(t *testing.T) {
	// A minimal synthetic bundle exercising all three framework rules.
	bundleJSON := []byte(`{
	  "bundleId":"b-test","issuedAt":"2026-12-11T00:00:00Z","count":8,
	  "attestations":[
	    {"fingerprint":"f1","instanceId":"aegisgate-adjudicated-20261211-003","iocType":"protocol_key","severity":"high","value":"hex_tool","context":"hexstrike @mcp.tool"},
	    {"fingerprint":"f2","instanceId":"aegisgate-adjudicated-20261211-003","iocType":"uri_string","severity":"high","value":"/api/hex","context":"HexStrike @app.route"},
	    {"fingerprint":"f3","instanceId":"aegisgate-adjudicated-20261211-003","iocType":"string","severity":"medium","value":"hexagent","context":"hexstrike agent class","expiresAt":"2027-01-10T00:00:00Z"},
	    {"fingerprint":"f4","instanceId":"aegisgate-adjudicated-20261211-003","iocType":"sha256","severity":"high","value":"aa","context":"pentagi sha256"},
	    {"fingerprint":"f5","instanceId":"aegisgate-adjudicated-20261211-001","iocType":"protocol_key","severity":"high","value":"hex_other","context":"hexstrike but wrong batch"},
	    {"fingerprint":"f6","instanceId":"aegisgate-adjudicated-20261211-002","iocType":"protocol_key","severity":"high","value":"graph_key","context":"loop tool (loop source github.com/R3DRUN3/loop @ abc)"},
	    {"fingerprint":"f7","instanceId":"aegisgate-adjudicated-20261211-002","iocType":"env_var","severity":"high","value":"LOOP_ENV","context":"loop source github.com/R3DRUN3/loop env"},
	    {"fingerprint":"f8","instanceId":"aegisgate-adjudicated-20261211-002","iocType":"http_header","severity":"high","value":"X-Strix-Workspace","context":"Strix source github.com/usestrix/strix @ 826bd57"}
	  ]}`)
	sub, err := ExtractSubset(bundleJSON)
	if err != nil {
		t.Fatalf("ExtractSubset: %v", err)
	}
	if sub.RowCount != 5 {
		t.Fatalf("selected %d rows, want 5 (hexstrike all 3 + loop pk + strix hdr; loop env excluded)", sub.RowCount)
	}
	got := map[string]string{}
	for _, r := range sub.Rows {
		got[r.Value] = r.Framework
	}
	wantValues := map[string]string{
		"hex_tool":          "hexstrike",
		"/api/hex":          "hexstrike",
		"hexagent":          "hexstrike",
		"graph_key":         "loop",
		"X-Strix-Workspace": "strix",
	}
	for want, fw := range wantValues {
		if got[want] != fw {
			t.Fatalf("value %q not selected as %s; got %v", want, fw, got)
		}
	}
	for _, not := range []string{"aa", "hex_other", "LOOP_ENV"} {
		if _, ok := got[not]; ok {
			t.Fatalf("value %q wrongly selected", not)
		}
	}
	if sub.ExtractionRule == "" || sub.SourceBundle != SourceBundlePath || sub.BundleID != "b-test" {
		t.Fatalf("provenance fields not carried: %+v", sub)
	}
	if !strings.Contains(strings.ToLower(sub.ExtractionRule), "hexstrike") {
		t.Fatal("extraction rule must document the selection")
	}
}

func readEmbeddedSubset() ([]byte, error) {
	return dataFS.ReadFile(SubsetFile)
}

func TestRowPresentSemantics(t *testing.T) {
	// uri_string rows match contained paths (URLs embed paths after
	// hostname characters by design).
	r := Row{IOCType: "uri_string", Value: "/api/leases/check"}
	if !rowPresent(r, strings.ToLower("https://host.example/api/leases/check")) {
		t.Fatal("uri_string must match contained path")
	}
	// Other types require token boundaries.
	r2 := Row{IOCType: "protocol_key", Value: "search_graph"}
	if rowPresent(r2, "search_graphics") {
		t.Fatal("protocol_key must not match as substring")
	}
	if rowPresent(r2, "re-search_graph") {
		t.Fatal("protocol_key must not match as suffix substring")
	}
	if !rowPresent(r2, "search_graph") {
		t.Fatal("protocol_key must match exact token")
	}
	if rowPresent(Row{IOCType: "string", Value: ""}, "anything") {
		t.Fatal("empty value must never match")
	}
	// Multi-occurrence scan finds the delimited instance.
	if !rowPresent(r2, "prefix_search_graph suffix search_graph.") {
		t.Fatal("delimited occurrence must match despite a non-matching one")
	}
}
