// SPDX-License-Identifier: Apache-2.0
// iocguard-sync — regenerates the vendored MCP-protocol-class IOC
// subset and its checksum manifest from the platform adjudicated
// bundle (the single source of truth).
//
// Invoked by scripts/iocguard-sync.sh; can be run directly:
//
//	go run ./internal/iocguard/sync -bundle /path/to/aegisgate-platform/pkg/ioc/data/artex-adjudicated-2026-12-11.json
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	iocguard "github.com/aegisgatesecurity/aegisgate-mcp/internal/iocguard"
)

// manifestFile is the checksum manifest relative to the iocguard
// package directory.
const manifestFile = "SYNC_CHECKSUMS.txt"

func run(args []string, stdout *os.File) error {
	fs := flag.NewFlagSet("iocguard-sync", flag.ContinueOnError)
	fs.SetOutput(stdout)
	bundlePath := fs.String("bundle", "", "path to the platform adjudicated bundle JSON (required)")
	pkgDir := fs.String("pkgdir", defaultPkgDir(), "iocguard package directory (defaults to this tool's parent)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bundlePath == "" {
		return fmt.Errorf("-bundle is required (see scripts/iocguard-sync.sh)")
	}
	return Sync(*bundlePath, *pkgDir)
}

// Sync regenerates the vendored subset JSON and SYNC_CHECKSUMS.txt.
// Exported for the package tests; the committed files must be
// byte-identical to its output.
func Sync(bundlePath, pkgDir string) error {
	bundleJSON, err := os.ReadFile(bundlePath)
	if err != nil {
		return fmt.Errorf("read bundle: %w", err)
	}
	sub, err := iocguard.ExtractSubset(bundleJSON)
	if err != nil {
		return err
	}
	out := iocguard.MustMarshal(sub)
	dataPath := filepath.Join(pkgDir, iocguard.SubsetFile)
	if err := os.WriteFile(dataPath, out, 0o644); err != nil {
		return fmt.Errorf("write subset: %w", err)
	}

	bundleSum := sha256.Sum256(bundleJSON)
	subSum := sha256.Sum256(out)
	manifest := fmt.Sprintf(`# Canonical checksums of the platform IOC bundle and the vendored
# MCP-protocol-class subset. Regenerate with scripts/iocguard-sync.sh
# (or go run ./internal/iocguard/sync). Consumed by
# internal/iocguard/sync_guard_test.go — do not hand-edit.
%s  platform-bundle  %s
%s  vendored-subset  %s
%d  vendored-rows  total
`, hex.EncodeToString(bundleSum[:]), iocguard.SourceBundlePath,
		hex.EncodeToString(subSum[:]), iocguard.SubsetFile, sub.RowCount)
	manifestPath := filepath.Join(pkgDir, manifestFile)
	if err := os.WriteFile(manifestPath, []byte(manifest), 0o644); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	fmt.Printf("wrote %s (%d rows: hexstrike=%d loop=%d strix=%d)\n",
		dataPath, sub.RowCount,
		sub.CountByFramework("hexstrike"), sub.CountByFramework("loop"), sub.CountByFramework("strix"))
	fmt.Printf("wrote %s\n", manifestPath)
	return nil
}

// defaultPkgDir returns the iocguard package directory containing this
// sync tool's parent (internal/iocguard), so the tool regenerates in
// place without flags.
func defaultPkgDir() string {
	wd, _ := os.Getwd()
	// go run executes from the module root; the package dir is the
	// tool's own directory minus the /sync leaf.
	if filepath.Base(wd) == "sync" {
		return filepath.Dir(wd)
	}
	return filepath.Join(wd, "internal", "iocguard")
}

func main() {
	os.Exit(mainExit())
}

// mainExit is the testable body of main: runs the CLI and returns the
// process exit code.
func mainExit() int {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "iocguard-sync: %v\n", err)
		return 1
	}
	return 0
}
