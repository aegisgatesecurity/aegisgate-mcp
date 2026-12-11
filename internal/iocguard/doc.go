// SPDX-License-Identifier: Apache-2.0
//
// Package iocguard vendors the MCP-protocol-class IOC subset of the
// AegisGate platform adjudicated bundle
// (pkg/ioc/data/artex-adjudicated-2026-12-11.json — single source of
// truth + founder adjudication record) and guards MCP server traffic
// against known adversary MCP/HTTP protocol markers: the hexstrike
// @mcp.tool names and @app.route paths, the loop graphd MCP protocol
// keys / X-Loop-Tool-Token / lease URIs, and the strix workspace/auth
// headers.
//
// Detection is exact-match (whole-token protocol keys/headers/routes),
// expiry-aware (time-boxed rows go quiet after expiresAt), and
// telemetry-first: matches surface as monitor-severity structured logs
// + audit entries; blocking only happens when the operator enables
// enforce mode AND the row is blocking-tier (high severity) — medium
// rows are MONITOR/alert-only by the founder 2026-12-11 ruling.
//
// The vendored copy is checksum-guarded: SYNC_CHECKSUMS.txt records
// the sha256 of the platform bundle and the vendored subset;
// scripts/iocguard-sync.sh regenerates both (the extraction itself
// lives in this package so regeneration is deterministic), and
// sync_guard_test.go fails on drift in either direction.
package iocguard
