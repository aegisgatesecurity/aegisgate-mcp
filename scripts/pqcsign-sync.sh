#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Regenerates internal/pqcsign/SYNC_CHECKSUMS.txt — the canonical
# cross-repo sync manifest for the vendored pqcsign copy.
#
# The manifest records the sha256 of EVERY .go file in the PLATFORM
# pkg/pqcsign (the upstream source of truth). The sync-guard test
# (internal/pqcsign/sync_guard_test.go) fails when either side drifts:
#   - vendored copy in internal/pqcsign no longer matches the manifest
#     (byte-identical for every file; doc.go additionally carries the
#     vendoring note, which the test strips before hashing), or
#   - the platform copy (when checked out next to this repo, or pointed
#     at by AEGISGATE_PLATFORM_PQCSIGN_DIR) no longer matches.
#
# Run this from the repo root after syncing the vendored copy:
#   AEGISGATE_PLATFORM_PQCSIGN_DIR=/path/to/aegisgate-platform/pkg/pqcsign \
#     ./scripts/pqcsign-sync.sh
set -euo pipefail

PLATFORM_DIR="${AEGISGATE_PLATFORM_PQCSIGN_DIR:-}"
if [ -z "$PLATFORM_DIR" ]; then
  for cand in ../aegisgate-platform/pkg/pqcsign ../../consolidated/aegisgate-platform/pkg/pqcsign ../consolidated/aegisgate-platform/pkg/pqcsign; do
    if [ -d "$cand" ]; then PLATFORM_DIR="$cand"; break; fi
  done
fi
if [ -z "$PLATFORM_DIR" ] || [ ! -d "$PLATFORM_DIR" ]; then
  echo "ERROR: platform pkg/pqcsign not found. Set AEGISGATE_PLATFORM_PQCSIGN_DIR." >&2
  exit 1
fi

MANIFEST="internal/pqcsign/SYNC_CHECKSUMS.txt"
{
  echo "# Canonical sha256 of platform pkg/pqcsign .go files (sorted by name)."
  echo "# Regenerate with scripts/pqcsign-sync.sh after syncing the vendored copy."
  echo "# Consumed by internal/pqcsign/sync_guard_test.go — do not hand-edit."
  for f in $(cd "$PLATFORM_DIR" && ls *.go | sort); do
    echo "$(sha256sum "$PLATFORM_DIR/$f" | cut -d' ' -f1)  $f"
  done
} > "$MANIFEST"
echo "wrote $MANIFEST:"
cat "$MANIFEST"
