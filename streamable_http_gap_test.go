// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate MCP — Streamable HTTP Gap-Closure Tests (task #9 Cluster B)
// =========================================================================
// Targets the uncovered statements in streamable_http.go identified by the
// coverage profile: body-read error leg, batch-initialize session surfacing
// (pins the Mcp-Session-Id header fix), all-notifications batch 202 path,
// elicitation-response POST branch, SSE Last-Event-ID replay, writeSSEResponse
// error legs, broadcastNotification error legs, sendElicitation error legs,
// and the listener startup failure.
// =========================================================================

package mcpsecurity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// shGapErrReader is an io.ReadCloser whose Read always fails, used to
// exercise the body-read error leg of handleMCP.
type shGapErrReader struct{}

func (shGapErrReader) Read([]byte) (int, error) { return 0, errors.New("gap: read failure") }
func (shGapErrReader) Close() error             { return nil }

// shGapFailWriter is an http.ResponseWriter whose Write always fails, used
// to exercise SSE write-error legs.
type shGapFailWriter struct{}

func (shGapFailWriter) Write([]byte) (int, error) { return 0, errors.New("gap: write failure") }
func (shGapFailWriter) Header() http.Header       { return http.Header{} }
func (shGapFailWriter) WriteHeader(int)           {}

// shGapEchoHandler responds to every request that carries an ID and returns
// nil for notifications (no ID), mirroring a minimal MCP server.
func shGapEchoHandler(conn *Connection, req *JSONRPCRequest) *JSONRPCResponse {
	if req.ID == nil {
		return nil
	}
	return &JSONRPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      req.ID,
		Result:  map[string]string{"status": "ok"},
	}
}

// shGapCanceledRequest builds a POST request whose context is already
// canceled, so handlers that block on r.Context().Done() return immediately.
func shGapCanceledRequest(t *testing.T) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return req.WithContext(ctx)
}

// ---------------------------------------------------------------------------
// Batch handling: initialize item surfaces Mcp-Session-Id (fix pin)
// ---------------------------------------------------------------------------

// TestSHGapBatchInitializeSurfacesSessionID pins the fix that a batch
// containing an initialize item surfaces the created session via the
// Mcp-Session-Id response header, matching the single-request path.
// Without the fix, batch clients could never authenticate subsequent calls.
func TestSHGapBatchInitializeSurfacesSessionID(t *testing.T) {
	tr := newStreamableHTTPTransport("127.0.0.1:0", shGapEchoHandler)
	ln, err := startStreamableHTTPListener(tr)
	if err != nil {
		t.Fatalf("listener: %v", err)
	}
	defer ln.Close()
	defer tr.httpSrv.Close()

	base := "http://" + ln.Addr().String() + "/mcp"

	batch := []JSONRPCRequest{
		{JSONRPC: JSONRPCVersion, Method: "initialize", ID: 1,
			Params: json.RawMessage(`{"protocolVersion":"2025-06-18","clientInfo":{"name":"gap","version":"1.0"}}`)},
		{JSONRPC: JSONRPCVersion, Method: "ping", ID: 2},
	}
	body, err := json.Marshal(batch)
	if err != nil {
		t.Fatalf("marshal batch: %v", err)
	}

	resp, err := http.Post(base, "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("post batch: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("batch status = %d, want 200", resp.StatusCode)
	}
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("batch initialize did not surface Mcp-Session-Id header")
	}

	var responses []JSONRPCResponse
	if err := json.NewDecoder(resp.Body).Decode(&responses); err != nil {
		t.Fatalf("decode batch responses: %v", err)
	}
	if len(responses) != 2 {
		t.Fatalf("batch responses = %d, want 2", len(responses))
	}
	// initialize item succeeds; the ping item arrives without a session
	// header on this first call, so per-item validation rejects it.
	if responses[0].Error != nil {
		t.Fatalf("initialize response has error: %+v", responses[0].Error)
	}
	if responses[1].Error == nil {
		t.Fatal("ping item without session should be rejected, got success")
	}

	// The surfaced session ID must be usable for subsequent requests.
	pingBody := `{"jsonrpc":"2.0","method":"ping","id":3}`
	req, err := http.NewRequest(http.MethodPost, base, strings.NewReader(pingBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Mcp-Session-Id", sid)
	req.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("follow-up ping: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("follow-up status = %d, want 200", resp2.StatusCode)
	}
}

// TestSHGapBatchAllNotificationsAccepted verifies a batch consisting solely
// of notifications returns 202 Accepted with an empty body.
func TestSHGapBatchAllNotificationsAccepted(t *testing.T) {
	tr := newStreamableHTTPTransport("127.0.0.1:0", shGapEchoHandler)
	ln, err := startStreamableHTTPListener(tr)
	if err != nil {
		t.Fatalf("listener: %v", err)
	}
	defer ln.Close()
	defer tr.httpSrv.Close()

	base := "http://" + ln.Addr().String() + "/mcp"

	// Establish a session first.
	initBody := `{"jsonrpc":"2.0","method":"initialize","id":1,"params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"gap","version":"1.0"}}}`
	resp, err := http.Post(base, "application/json", strings.NewReader(initBody))
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	sid := resp.Header.Get("Mcp-Session-Id")
	resp.Body.Close()
	if sid == "" {
		t.Fatal("no session ID from initialize")
	}

	batch := []JSONRPCRequest{
		{JSONRPC: JSONRPCVersion, Method: "notifications/initialized"},
		{JSONRPC: JSONRPCVersion, Method: "notifications/cancelled"},
	}
	body, err := json.Marshal(batch)
	if err != nil {
		t.Fatalf("marshal batch: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, base, strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Mcp-Session-Id", sid)
	req.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post notification batch: %v", err)
	}
	defer resp2.Body.Close()

	if resp2.StatusCode != http.StatusAccepted {
		t.Fatalf("notification batch status = %d, want 202", resp2.StatusCode)
	}
	buf := make([]byte, 512)
	n, _ := resp2.Body.Read(buf)
	if n != 0 {
		t.Fatalf("notification batch should have empty body, got %q", buf[:n])
	}
}

// ---------------------------------------------------------------------------
// handleMCP body-read error leg
// ---------------------------------------------------------------------------

func TestSHGapMCPBodyReadError(t *testing.T) {
	tr := newStreamableHTTPTransport("127.0.0.1:0", shGapEchoHandler)
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Body = shGapErrReader{}
	rec := httptest.NewRecorder()

	tr.handleMCP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "failed to read body") {
		t.Fatalf("body = %q, want it to mention read failure", rec.Body.String())
	}
}

// ---------------------------------------------------------------------------
// Elicitation response POST branch (result + error variants)
// ---------------------------------------------------------------------------

func TestSHGapElicitationResponsePOSTAccepted(t *testing.T) {
	tr := newStreamableHTTPTransport("127.0.0.1:0", shGapEchoHandler)

	// --- result variant ---
	reqID1, ch1 := tr.elicitReg.register()
	body1 := `{"jsonrpc":"2.0","id":` + json.Number(int64ToString(reqID1)).String() +
		`,"result":{"action":"accept","content":{"answer":"yes"}}}`
	rec1 := httptest.NewRecorder()
	tr.handleMCP(rec1, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body1)))
	if rec1.Code != http.StatusAccepted {
		t.Fatalf("result variant status = %d, want 202", rec1.Code)
	}
	select {
	case resp := <-ch1:
		if resp.err != nil {
			t.Fatalf("result variant delivered error: %v", resp.err)
		}
		if resp.result == nil || resp.result.Action != "accept" {
			t.Fatalf("result variant action = %+v, want accept", resp.result)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("elicitation response not delivered (result variant)")
	}

	// --- error variant ---
	reqID2, ch2 := tr.elicitReg.register()
	body2 := `{"jsonrpc":"2.0","id":` + json.Number(int64ToString(reqID2)).String() +
		`,"error":{"code":-32000,"message":"declined"}}`
	rec2 := httptest.NewRecorder()
	tr.handleMCP(rec2, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body2)))
	if rec2.Code != http.StatusAccepted {
		t.Fatalf("error variant status = %d, want 202", rec2.Code)
	}
	select {
	case resp := <-ch2:
		if resp.err == nil {
			t.Fatal("error variant should deliver an error, got nil")
		}
		if !strings.Contains(resp.err.Error(), "declined") {
			t.Fatalf("error variant err = %v, want it to carry the JSON-RPC error", resp.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("elicitation response not delivered (error variant)")
	}

	if n := tr.elicitReg.pendingCount(); n != 0 {
		t.Fatalf("pendingCount = %d after delivery, want 0", n)
	}
}

// int64ToString avoids strconv import churn in this test file.
func int64ToString(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// ---------------------------------------------------------------------------
// SSE Last-Event-ID replay
// ---------------------------------------------------------------------------

func TestSHGapSSEReplayOnReconnect(t *testing.T) {
	tr := newStreamableHTTPTransport("127.0.0.1:0", shGapEchoHandler)
	sess := tr.createSession()
	sess.bufferEvent(1, []byte(`{"n":1}`))
	sess.bufferEvent(2, []byte(`{"n":2}`))

	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Mcp-Session-Id", sess.id)
	req.Header.Set("Last-Event-ID", "1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // handler blocks on ctx.Done(); pre-canceled returns immediately
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	tr.handleSSEStream(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, ": stream-open") {
		t.Fatalf("body missing stream-open marker: %q", body)
	}
	if !strings.Contains(body, "id: 2\n") {
		t.Fatalf("replay missing event 2: %q", body)
	}
	if strings.Contains(body, "id: 1\n") {
		t.Fatalf("replay should skip event 1 (Last-Event-ID=1): %q", body)
	}
	// Connection must be unregistered after the handler returns.
	tr.sseConnMu.RLock()
	n := len(tr.sseConns[sess.id])
	tr.sseConnMu.RUnlock()
	if n != 0 {
		t.Fatalf("sseConns[%s] = %d after handler return, want 0", sess.id, n)
	}
}

// ---------------------------------------------------------------------------
// writeSSEResponse error legs
// ---------------------------------------------------------------------------

func TestSHGapWriteSSEResponseNoSession(t *testing.T) {
	tr := newStreamableHTTPTransport("127.0.0.1:0", shGapEchoHandler)
	resp := &JSONRPCResponse{JSONRPC: JSONRPCVersion, ID: 7, Result: "ok"}
	req := shGapCanceledRequest(t)

	rec := httptest.NewRecorder()
	tr.writeSSEResponse(rec, resp, "no-such-session", req)

	body := rec.Body.String()
	if !strings.HasPrefix(body, "data: ") {
		t.Fatalf("body should start with bare data: event, got %q", body)
	}
	if strings.Contains(body, "id: ") {
		t.Fatalf("body should not carry an event ID without a session: %q", body)
	}
}

func TestSHGapWriteSSEResponseMarshalError(t *testing.T) {
	tr := newStreamableHTTPTransport("127.0.0.1:0", shGapEchoHandler)
	// Unmarshalable Result forces json.Marshal to fail.
	resp := &JSONRPCResponse{JSONRPC: JSONRPCVersion, ID: 1, Result: make(chan int)}
	req := shGapCanceledRequest(t)

	rec := httptest.NewRecorder()
	tr.writeSSEResponse(rec, resp, "marshal-err-session", req)

	if rec.Body.Len() != 0 {
		t.Fatalf("marshal failure should write nothing, got %q", rec.Body.String())
	}
	tr.sseConnMu.RLock()
	n := len(tr.sseConns)
	tr.sseConnMu.RUnlock()
	if n != 0 {
		t.Fatalf("marshal failure should not register an SSE conn, got %d", n)
	}
}

// ---------------------------------------------------------------------------
// broadcastNotification error legs
// ---------------------------------------------------------------------------

func TestSHGapBroadcastNotificationMarshalError(t *testing.T) {
	tr := newStreamableHTTPTransport("127.0.0.1:0", shGapEchoHandler)
	rec := httptest.NewRecorder()
	tr.sseConnMu.Lock()
	tr.sseConns["s"] = []*sseConn{{w: rec, canFlush: false}}
	tr.sseConnMu.Unlock()

	// Unmarshalable params must abort before any connection write.
	tr.broadcastNotification("test/method", make(chan int))

	if rec.Body.Len() != 0 {
		t.Fatalf("marshal error should write nothing to conns, got %q", rec.Body.String())
	}
}

func TestSHGapBroadcastNotificationWriteError(t *testing.T) {
	tr := newStreamableHTTPTransport("127.0.0.1:0", shGapEchoHandler)
	tr.sseConnMu.Lock()
	tr.sseConns["s"] = []*sseConn{{w: shGapFailWriter{}, canFlush: false}}
	tr.sseConnMu.Unlock()

	// Write failure is logged and skipped; the conn stays registered.
	tr.broadcastNotification("test/method", map[string]string{"a": "b"})

	tr.sseConnMu.RLock()
	n := len(tr.sseConns["s"])
	tr.sseConnMu.RUnlock()
	if n != 1 {
		t.Fatalf("sseConns[s] = %d after write error, want 1 (conn retained)", n)
	}
}

// ---------------------------------------------------------------------------
// sendElicitation error legs
// ---------------------------------------------------------------------------

func TestSHGapSendElicitationNoRegistry(t *testing.T) {
	tr := newStreamableHTTPTransport("127.0.0.1:0", shGapEchoHandler)
	tr.elicitReg = nil

	_, err := tr.sendElicitation("s", &ElicitationParams{Message: "x"})
	if err == nil || !strings.Contains(err.Error(), "no registry") {
		t.Fatalf("err = %v, want no-registry error", err)
	}
}

func TestSHGapSendElicitationSSEWriteError(t *testing.T) {
	tr := newStreamableHTTPTransport("127.0.0.1:0", shGapEchoHandler)
	tr.sseConnMu.Lock()
	tr.sseConns["s"] = []*sseConn{{w: shGapFailWriter{}, canFlush: false}}
	tr.sseConnMu.Unlock()

	// A channel in RequestedSchema also exercises buildElicitationRequest's
	// marshal-fallback leg in elicitation.go.
	params := &ElicitationParams{
		Message:         "provide input",
		RequestedSchema: map[string]interface{}{"bad": make(chan int)},
	}
	_, err := tr.sendElicitation("s", params)
	if err == nil || !strings.Contains(err.Error(), "failed to send via SSE") {
		t.Fatalf("err = %v, want SSE send failure", err)
	}
	if n := tr.elicitReg.pendingCount(); n != 0 {
		t.Fatalf("pendingCount = %d after send failure, want 0 (cancelled)", n)
	}
}

// ---------------------------------------------------------------------------
// Listener startup failure
// ---------------------------------------------------------------------------

func TestSHGapStartStreamableHTTPListenerBadAddr(t *testing.T) {
	tr := newStreamableHTTPTransport("256.256.256.256:7", shGapEchoHandler)
	ln, err := startStreamableHTTPListener(tr)
	if err == nil {
		ln.Close()
		t.Fatal("expected listen error for invalid address")
	}
	if ln != nil {
		t.Fatal("listener should be nil on error")
	}
}
