package iocguard

import (
	"testing"
)

// Corrected rewrite: the original harness output tested a nonexistent
// Load(path string) ([]Rule, error) API and never compiled (the harness's
// VERIFY ran while the file sat misplaced in the repo root, so the iocguard
// package compiled without it — a vacuous verify). Rewritten against the
// real API: Load() (*Guard, error) + ParseSubset(data []byte) (*Subset, error).

// TestLoad_EmbeddedFSSuccess: Load() reads the real vendored subset from the
// embedded FS and returns a usable, telemetry-first Guard.
func TestLoad_EmbeddedFSSuccess(t *testing.T) {
	g, err := Load()
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if g == nil {
		t.Fatalf("Load() = nil Guard, want non-nil")
	}
	if n := g.RowCount(); n == 0 {
		t.Fatalf("Load() Guard has 0 rows — vendored subset missing or empty")
	}
	if g.Enforce() {
		t.Fatalf("new Guard enforce=true, want default off (telemetry-first)")
	}
}

// TestParseSubset_CorruptJSONFailClosed: malformed JSON must fail closed —
// non-nil error AND nil subset, never partial state.
func TestParseSubset_CorruptJSONFailClosed(t *testing.T) {
	sub, err := ParseSubset([]byte(`{"id":"ioc-1",,,, not json`))
	if err == nil {
		t.Fatalf("ParseSubset(corrupt) = nil error, want fail-closed error")
	}
	if sub != nil {
		t.Fatalf("fail-closed violated: non-nil subset alongside error: %#v", sub)
	}
}

// TestParseSubset_EmptyFailClosed: empty input must fail closed.
func TestParseSubset_EmptyFailClosed(t *testing.T) {
	sub, err := ParseSubset([]byte{})
	if err == nil {
		t.Fatalf("ParseSubset(empty) = nil error, want fail-closed error")
	}
	if sub != nil {
		t.Fatalf("fail-closed violated: non-nil subset alongside error")
	}
}

// TestParseSubset_TruncatedJSONFailClosed: input truncated mid-record must
// fail closed with no partial subset.
func TestParseSubset_TruncatedJSONFailClosed(t *testing.T) {
	sub, err := ParseSubset([]byte(`[{"id":"ioc-1","value":"10.0.0.1","type":"ipv4"`))
	if err == nil {
		t.Fatalf("ParseSubset(truncated) = nil error, want fail-closed error")
	}
	if sub != nil {
		t.Fatalf("fail-closed violated: non-nil subset alongside error")
	}
}
