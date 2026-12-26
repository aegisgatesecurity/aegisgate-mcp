package mcpsecurity

// server_gap_test.go closes the remaining uncovered statements in server.go
// (handleMCPProtocol): the three ElicitFunc error branches (send / read /
// parse failure), the batched LastSeen update, and the batch-dispatch
// handler / no-handler branches.

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

// elicitationProbeServer builds a server whose HandleFunc invokes
// conn.ElicitFunc once and forwards the resulting error to errCh.
func elicitationProbeServer(errCh chan error, writeTimeout time.Duration) *Server {
	return NewServer(&ServerConfig{
		Address:      "127.0.0.1:0",
		ReadTimeout:  5 * time.Second,
		WriteTimeout: writeTimeout,
		IdleTimeout:  5 * time.Second,
		HandleFunc: func(conn *Connection, req *JSONRPCRequest) *JSONRPCResponse {
			_, err := conn.ElicitFunc(&ElicitationParams{Message: "probe"})
			errCh <- err
			return &JSONRPCResponse{JSONRPC: JSONRPCVersion, ID: req.ID}
		},
	})
}

func startProbeServer(t *testing.T, srv *Server) net.Conn {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := srv.StartContext(ctx); err != nil {
		t.Fatalf("StartContext: %v", err)
	}
	t.Cleanup(func() { _ = srv.Stop() })
	conn, err := net.Dial("tcp", srv.listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func waitProbeError(t *testing.T, errCh chan error) error {
	t.Helper()
	select {
	case err := <-errCh:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for elicitation error")
		return nil
	}
}

// TestServerGapElicitFuncSendFailure covers server.go:226-228 — the
// ElicitFunc encode-failure branch. With an impossibly short WriteTimeout
// the write deadline has already expired when encoder.Encode runs, so
// ElicitFunc must cancel the pending elicitation and wrap the send error.
func TestServerGapElicitFuncSendFailure(t *testing.T) {
	errCh := make(chan error, 1)
	srv := elicitationProbeServer(errCh, 1*time.Nanosecond)
	conn := startProbeServer(t, srv)

	if _, err := conn.Write([]byte(`{"jsonrpc":"2.0","method":"ping","id":1}` + "\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}

	err := waitProbeError(t, errCh)
	if err == nil {
		t.Fatal("expected elicitation send error, got nil")
	}
	if !strings.Contains(err.Error(), "elicitation: failed to send request") {
		t.Errorf("error = %v, want it to contain %q", err, "elicitation: failed to send request")
	}
}

// TestServerGapElicitFuncReadFailure covers server.go:234-236 — the
// ElicitFunc decode-failure branch. The client answers the elicitation
// request with malformed JSON, so decoder.Decode fails and ElicitFunc must
// cancel the pending elicitation and wrap the read error.
func TestServerGapElicitFuncReadFailure(t *testing.T) {
	errCh := make(chan error, 1)
	srv := elicitationProbeServer(errCh, 5*time.Second)
	conn := startProbeServer(t, srv)

	if _, err := conn.Write([]byte(`{"jsonrpc":"2.0","method":"ping","id":1}` + "\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	// Elicitation response slot: malformed JSON makes Decode fail.
	if _, err := conn.Write([]byte("this is not json\n")); err != nil {
		t.Fatalf("write garbage: %v", err)
	}

	err := waitProbeError(t, errCh)
	if err == nil {
		t.Fatal("expected elicitation read error, got nil")
	}
	if !strings.Contains(err.Error(), "elicitation: failed to read response") {
		t.Errorf("error = %v, want it to contain %q", err, "elicitation: failed to read response")
	}
}

// TestServerGapElicitFuncParseFailure covers server.go:239-241 — the
// ElicitFunc parse-failure branch. The client answers the elicitation with
// a JSON-RPC error response; parseElicitationResponse rejects it and
// ElicitFunc must cancel the pending elicitation and surface the error.
func TestServerGapElicitFuncParseFailure(t *testing.T) {
	errCh := make(chan error, 1)
	srv := elicitationProbeServer(errCh, 5*time.Second)
	conn := startProbeServer(t, srv)

	if _, err := conn.Write([]byte(`{"jsonrpc":"2.0","method":"ping","id":1}` + "\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	// Elicitation response slot: a valid JSON-RPC error response, which
	// parseElicitationResponse turns into "elicitation error: ...".
	resp := `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"client refused"}}` + "\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		t.Fatalf("write error response: %v", err)
	}

	err := waitProbeError(t, errCh)
	if err == nil {
		t.Fatal("expected elicitation parse error, got nil")
	}
	want := "elicitation error: client refused (code -32000)"
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

// TestServerGapBatchLastSeenUpdate covers server.go:284-286 — the batched
// LastSeen update. A message decoded at least lastSeenInterval (5s) after
// the connection's last batch update must advance the connection's lastSeen.
func TestServerGapBatchLastSeenUpdate(t *testing.T) {
	srv := NewServer(&ServerConfig{
		Address:      "127.0.0.1:0",
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 5 * time.Second,
		IdleTimeout:  1 * time.Hour,
		HandleFunc: func(conn *Connection, req *JSONRPCRequest) *JSONRPCResponse {
			return &JSONRPCResponse{JSONRPC: JSONRPCVersion, ID: req.ID, Result: "ok"}
		},
	})
	conn := startProbeServer(t, srv)

	// Wait for the server to register the connection, then capture its
	// initial lastSeen value.
	var c *Connection
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		srv.connMu.RLock()
		if len(srv.connections) == 1 {
			for _, v := range srv.connections {
				c = v
			}
		}
		srv.connMu.RUnlock()
		if c != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c == nil {
		t.Fatal("server never registered the connection")
	}
	before := c.GetLastSeen()

	// Sleep past the 5s batch interval, then send a message: the update
	// branch must fire and advance lastSeen.
	time.Sleep(5500 * time.Millisecond)
	enc := json.NewEncoder(conn)
	if err := enc.Encode(&JSONRPCRequest{JSONRPC: JSONRPCVersion, Method: "ping", ID: 1}); err != nil {
		t.Fatalf("encode request: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	dec := json.NewDecoder(conn)
	var resp JSONRPCResponse
	if err := dec.Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Error != nil {
		t.Fatalf("unexpected error response: %+v", resp.Error)
	}

	after := c.GetLastSeen()
	if !after.After(before) {
		t.Fatalf("lastSeen did not advance: before=%v after=%v", before, after)
	}
	if d := after.Sub(before); d < 5*time.Second {
		t.Errorf("lastSeen advanced by %v, want >= 5s", d)
	}
}

// TestServerGapBatchDispatchWithHandler covers server.go:308-310 — the
// batch dispatch branch that routes each batch item through the configured
// *RequestHandler when no HandleFunc is set.
func TestServerGapBatchDispatchWithHandler(t *testing.T) {
	handler := NewRequestHandler(allowAllAuthorizer(), nil, nil)
	srv := NewServer(&ServerConfig{
		Address:      "127.0.0.1:0",
		Handler:      handler,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
		IdleTimeout:  5 * time.Second,
	})
	conn := startProbeServer(t, srv)

	batch := []JSONRPCRequest{
		{JSONRPC: JSONRPCVersion, Method: "ping", ID: 1},
		{JSONRPC: JSONRPCVersion, Method: "ping", ID: 2},
	}
	enc := json.NewEncoder(conn)
	if err := enc.Encode(batch); err != nil {
		t.Fatalf("encode batch: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	dec := json.NewDecoder(conn)
	var resp []JSONRPCResponse
	if err := dec.Decode(&resp); err != nil {
		t.Fatalf("decode batch response: %v", err)
	}
	if len(resp) != 2 {
		t.Fatalf("len(resp) = %d, want 2", len(resp))
	}
	for i, r := range resp {
		if r.Error != nil {
			t.Errorf("resp[%d].Error = %+v, want nil", i, r.Error)
		}
		if id, ok := r.ID.(float64); !ok || id != float64(i+1) {
			t.Errorf("resp[%d].ID = %v, want %d", i, r.ID, i+1)
		}
	}
}

// TestServerGapBatchDispatchNoHandler covers server.go:311-315 — the batch
// dispatch fallback when neither HandleFunc nor Handler is configured: every
// batch item must get an ErrorInternal "no handler configured" response.
func TestServerGapBatchDispatchNoHandler(t *testing.T) {
	srv := NewServer(&ServerConfig{
		Address:      "127.0.0.1:0",
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
		IdleTimeout:  5 * time.Second,
	})
	conn := startProbeServer(t, srv)

	batch := []JSONRPCRequest{
		{JSONRPC: JSONRPCVersion, Method: "ping", ID: 7},
		{JSONRPC: JSONRPCVersion, Method: "ping", ID: 8},
	}
	enc := json.NewEncoder(conn)
	if err := enc.Encode(batch); err != nil {
		t.Fatalf("encode batch: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	dec := json.NewDecoder(conn)
	var resp []JSONRPCResponse
	if err := dec.Decode(&resp); err != nil {
		t.Fatalf("decode batch response: %v", err)
	}
	if len(resp) != 2 {
		t.Fatalf("len(resp) = %d, want 2", len(resp))
	}
	for i, r := range resp {
		if r.Error == nil {
			t.Fatalf("resp[%d]: expected error response, got none", i)
		}
		if r.Error.Code != ErrorInternal {
			t.Errorf("resp[%d].Error.Code = %d, want %d", i, r.Error.Code, ErrorInternal)
		}
		if r.Error.Message != "no handler configured" {
			t.Errorf("resp[%d].Error.Message = %q, want %q", i, r.Error.Message, "no handler configured")
		}
		if id, ok := r.ID.(float64); !ok || id != float64(7+i) {
			t.Errorf("resp[%d].ID = %v, want %d", i, r.ID, 7+i)
		}
	}
}
