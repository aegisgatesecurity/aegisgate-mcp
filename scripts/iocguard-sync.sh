#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Regenerates internal/iocguard/data/*.json + SYNC_CHECKSUMS.txt — the
# vendored MCP-protocol-class IOC subset of the platform adjudicated
# bundle (the single source of truth + founder adjudication record).
#
# Mirrors scripts/pqcsign-sync.sh: the platform bundle is the upstream
# source; the extraction itself lives in internal/iocguard
# (ExtractSubset, deterministic), driven here via
# `go run ./internal/iocguard/sync`. The checksum manifest
# (internal/iocguard/SYNC_CHECKSUMS.txt) records the sha256 of the
# platform bundle and of the regenerated vendored subset; the
# sync-guard test (internal/iocguard/sync_guard_test.go) fails when
# either side drifts.
#
# Run this from the repo root after the platform bundle changes:
#   AEGISGATE_PLATFORM_IOC_BUNDLE=/path/to/aegisgate-platform/pkg/ioc/data/artex-adjudicated-2026-12-11.json \
#     ./scripts/iocguard-sync.sh
set -euo pipefail

BUNDLE="${AEGISGATE_PLATFORM_IOC_BUNDLE:-}"
if [ -z "$BUNDLE" ]; then
  for cand in \
    ../aegisgate-platform/pkg/ioc/data/artex-adjudicated-2026-12-11.json \
    ../../consolidated/aegisgate-platform/pkg/ioc/data/artex-adjudicated-2026-12-11.json \
    ../consolidated/aegisgate-platform/pkg/ioc/data/artex-adjudicated-2026-12-11.json; do
    if [ -f "$cand" ]; then BUNDLE="$cand"; break; fi
  done
fi
if [ -z "$BUNDLE" ] || [ ! -f "$BUNDLE" ]; then
  echo "ERROR: platform IOC bundle not found. Set AEGISGATE_PLATFORM_IOC_BUNDLE." >&2
  exit 1
fi

go run ./internal/iocguard/sync -bundle "$BUNDLE" -pkgdir internal/iocguard
echo "---"
echo "manifest:"
cat internal/iocguard/SYNC_CHECKSUMS.txt
