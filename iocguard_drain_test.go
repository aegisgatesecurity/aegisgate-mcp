package iocguard

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTempFile writes content to a uniquely named file under t.TempDir and
// returns its path.
func writeTempFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("writing fixture %s: %v", name, err)
	}
	return p
}

// assertFailClosed asserts the contract that a failed load yields no usable
// state: the error is non-nil and the returned value carries no entries.
func assertFailClosed(t *testing.T, got []Rule, err error, wantErrSubstr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected a non-nil error, got nil (fail-closed violated)")
	}
	if wantErrSubstr != "" && !strings.Contains(err.Error(), wantErrSubstr) {
		t.Fatalf("error %q does not contain %q", err.Error(), wantErrSubstr)
	}
	if len(got) != 0 {
		t.Fatalf("fail-closed violated: got %d rules alongside error: %#v", len(got), got)
	}
}

func TestLoad_EmbeddedFSSuccess(t *testing.T) {
	const payload = `[
	  {"id":"ioc-1","value":"10.0.0.1","type":"ipv4"},
	  {"id":"ioc-2","value":"evil.example.com","type":"domain"}
	]`
	path := writeTempFile(t, "ioc.json", payload)

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load(%q) unexpected error: %v", path, err)
	}
	if len(got) != 2 {
		t.Fatalf("Load(%q) = %d rules, want 2: %#v", path, len(got), got)
	}
	if got[0].ID != "ioc-1" || got[1].ID != "ioc-2" {
		t.Fatalf("Load(%q) decoded IDs = %q,%q, want ioc-1,ioc-2", path, got[0].ID, got[1].ID)
	}
}

func TestLoad_CorruptJSONFailClosed(t *testing.T) {
	path := writeTempFile(t, "corrupt.json", `{"id":"ioc-1",,,, not json`)

	got, err := Load(path)
	assertFailClosed(t, got, err, "")
}

func TestLoad_MissingFileFailClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "does-not-exist.json")

	got, err := Load(path)
	assertFailClosed(t, got, err, "")
	if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load(%q) error %v is not a not-exist error", path, err)
	}
}
