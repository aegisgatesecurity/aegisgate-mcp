// SPDX-License-Identifier: Apache-2.0
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testBundle = `{
  "bundleId":"b-test","issuedAt":"2026-12-11T00:00:00Z","count":2,
  "attestations":[
    {"fingerprint":"f1","instanceId":"aegisgate-adjudicated-20261211-003","iocType":"protocol_key","severity":"high","value":"hex_tool","context":"hexstrike @mcp.tool"},
    {"fingerprint":"f2","instanceId":"aegisgate-adjudicated-20261211-002","iocType":"http_header","severity":"high","value":"X-Strix-Workspace","context":"Strix source github.com/usestrix/strix"}
  ]}`

func TestSyncRegeneratesVendoredFiles(t *testing.T) {
	tmp := t.TempDir()
	bundle := filepath.Join(tmp, "bundle.json")
	if err := os.WriteFile(bundle, []byte(testBundle), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgDir := filepath.Join(tmp, "iocguard")
	dataDir := filepath.Join(pkgDir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Sync(bundle, pkgDir); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	sub, err := os.ReadFile(filepath.Join(pkgDir, "data", "mcp-protocol-subset-2026-12-11.json"))
	if err != nil {
		t.Fatalf("vendored subset not written: %v", err)
	}
	if !strings.Contains(string(sub), `"hex_tool"`) {
		t.Fatal("vendored subset missing extracted row")
	}
	manifest, err := os.ReadFile(filepath.Join(pkgDir, manifestFile))
	if err != nil {
		t.Fatalf("manifest not written: %v", err)
	}
	mtext := string(manifest)
	for _, want := range []string{"platform-bundle", "vendored-subset", "vendored-rows"} {
		if !strings.Contains(mtext, want) {
			t.Fatalf("manifest missing %q:\n%s", want, mtext)
		}
	}
	if !strings.Contains(mtext, "vendored-rows  total") {
		t.Fatalf("manifest rows line malformed:\n%s", mtext)
	}
	// Idempotence: a second sync produces identical bytes.
	if err := Sync(bundle, pkgDir); err != nil {
		t.Fatalf("second Sync: %v", err)
	}
	sub2, err := os.ReadFile(filepath.Join(pkgDir, "data", "mcp-protocol-subset-2026-12-11.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(sub) != string(sub2) {
		t.Fatal("Sync is not deterministic")
	}
}

func TestSyncErrors(t *testing.T) {
	tmp := t.TempDir()
	if err := Sync(filepath.Join(tmp, "missing.json"), tmp); err == nil {
		t.Fatal("Sync accepted a missing bundle")
	}
	badBundle := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badBundle, []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Sync(badBundle, tmp); err == nil {
		t.Fatal("Sync accepted an invalid bundle")
	}
	// Writing the manifest into a nonexistent directory must fail.
	if err := Sync(badBundle, filepath.Join(tmp, "no-such-dir")); err == nil {
		t.Fatal("Sync accepted an unwritable target dir")
	}
}

func TestRunFlagErrors(t *testing.T) {
	if err := run(nil, os.Stdout); err == nil {
		t.Fatal("run without -bundle must fail")
	}
	if err := run([]string{"-bundle"}, os.Stdout); err == nil {
		t.Fatal("run with a malformed flag set must fail")
	}
}

func TestRunSuccessAndMainExit(t *testing.T) {
	tmp := t.TempDir()
	bundle := filepath.Join(tmp, "bundle.json")
	if err := os.WriteFile(bundle, []byte(testBundle), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgDir := filepath.Join(tmp, "iocguard", "")
	if err := os.MkdirAll(filepath.Join(pkgDir, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-bundle", bundle, "-pkgdir", pkgDir}, os.Stdout); err != nil {
		t.Fatalf("run success path failed: %v", err)
	}
	if code := mainExit(); code == 0 {
		// mainExit with the test runner's argv (no -bundle) must fail.
		t.Fatal("mainExit without -bundle must exit non-zero")
	}
	// Success path via mainExit with a valid argv.
	oldArgs := os.Args
	os.Args = []string{"iocguard-sync", "-bundle", bundle, "-pkgdir", pkgDir}
	defer func() { os.Args = oldArgs }()
	if code := mainExit(); code != 0 {
		t.Fatalf("mainExit with valid argv must exit 0, got %d", code)
	}
}

func TestSyncUnwritableDataPath(t *testing.T) {
	tmp := t.TempDir()
	bundle := filepath.Join(tmp, "bundle.json")
	if err := os.WriteFile(bundle, []byte(testBundle), 0o644); err != nil {
		t.Fatal(err)
	}
	// Block the data-file write by making the target path a directory.
	pkgDir := filepath.Join(tmp, "iocguard")
	blocked := filepath.Join(pkgDir, "data", "mcp-protocol-subset-2026-12-11.json")
	if err := os.MkdirAll(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Sync(bundle, pkgDir); err == nil {
		t.Fatal("Sync must fail when the subset data path is unwritable")
	}
}

func TestDefaultPkgDir(t *testing.T) {
	d := defaultPkgDir()
	if d == "" {
		t.Fatal("defaultPkgDir empty")
	}
}
