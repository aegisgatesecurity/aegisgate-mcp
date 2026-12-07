#!/usr/bin/env bash
# =========================================================================
# AegisGate MCP — per-package coverage gate (90% hard floor)
#
# Usage: scripts/check-package-coverage.sh <test-output-file>
#
# Parses ALL "coverage: X% of statements" lines from `go test -cover`
# output (both "ok" lines and the 0.0% "[no tests to run]" lines) and
# fails if ANY package is below 90%. Also cross-checks against
# `go list ./...` so a package missing from the coverage output entirely
# (e.g. excluded by build tags) cannot silently slip through.
#
# Doctrine (2026-12-07): 90% per-package is a universal hard floor.
# No exemptions. A package with 0% coverage fails this gate.
# =========================================================================
set -u

FLOOR=90

if [ $# -ne 1 ]; then
    echo "usage: $0 <test-output-file>" >&2
    exit 2
fi
TEST_OUT="$1"

if [ ! -f "$TEST_OUT" ]; then
    echo "FAIL: test output file not found: $TEST_OUT" >&2
    exit 1
fi

# Any test failure is fatal, regardless of coverage.
if grep -q '^FAIL' "$TEST_OUT"; then
    echo "FAIL: test failures present in $TEST_OUT" >&2
    exit 1
fi

# --- Collect every per-package coverage number --------------------------
# Output lines look like:
#   ok  \tgithub.com/.../pkg\t1.2s\tcoverage: 87.3% of statements
#   \tgithub.com/.../pkg\t\tcoverage: 0.0% of statements [no tests to run]
# We print "pkg pct" pairs (pct without the % sign).
COVERAGE_LIST=$(grep 'coverage: [0-9.]*% of statements' "$TEST_OUT" \
    | awk '{
        pct = ""
        for (i = 1; i <= NF; i++) {
            if ($i == "coverage:") { pct = $(i+1) }
            if ($i ~ /aegisgate-mcp/) { pkg = $i }
        }
        if (pct != "" && pkg != "") {
            gsub(/%/, "", pct)
            print pkg, pct
        }
      }')

if [ -z "$COVERAGE_LIST" ]; then
    echo "FAIL: no per-package coverage lines found in $TEST_OUT" >&2
    exit 1
fi

# --- Every package in the module must appear in the coverage output ----
EXPECTED=$(cd "$(dirname "$0")/.." && go list ./...)
MISSING=0
for pkg in $EXPECTED; do
    if ! printf '%s\n' "$COVERAGE_LIST" | grep -q "^${pkg} "; then
        echo "FAIL: $pkg has no coverage line (missing from build or no tests reported)"
        MISSING=1
    fi
done

# --- Check each package against the floor -------------------------------
FAIL=0
COUNT=0
while read -r pkg pct; do
    [ -z "$pkg" ] && continue
    COUNT=$((COUNT + 1))
    PASS=$(awk -v a="$pct" -v b="$FLOOR" 'BEGIN { print (a >= b) ? 1 : 0 }')
    if [ "$PASS" != "1" ]; then
        echo "FAIL: $pkg coverage ${pct}% < ${FLOOR}%"
        FAIL=1
    else
        echo "  ok: $pkg ${pct}%"
    fi
done <<EOF
$COVERAGE_LIST
EOF

echo "Per-package coverage gate: $COUNT packages checked, floor ${FLOOR}%"

if [ "$FAIL" -ne 0 ] || [ "$MISSING" -ne 0 ]; then
    echo "FAIL: per-package coverage below the ${FLOOR}% hard floor" >&2
    exit 1
fi
echo "PASS: every package >= ${FLOOR}%"
