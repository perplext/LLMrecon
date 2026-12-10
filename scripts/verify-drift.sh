#!/usr/bin/env bash
# verify-drift.sh — assert derived artifacts match their sources of truth.
#
# Four checks:
#   1. OWASP compliance codegen — `go generate ./...` produces no diff in
#      src/compliance/owasp_agentic_generated.go.
#   2. Go-version pins — every go-version: '1.X' in .github/workflows/*.yml
#      and FROM golang:1.X in Dockerfile matches go.mod's `go 1.X` directive.
#   3. OWASP YAML ↔ code id resolution — every attack_techniques.id and
#      technique_index entry in templates/owasp_agentic_2026.yaml resolves
#      to either a registered module name or a known TechniqueInfo ID.
#      (v0.10.0 #179)
#   4. VERSION, the binary's default version, the README badge and the
#      newest CHANGELOG release heading agree. (v0.14.3)
#   5. docs/modules.md matches `llmrecon attack list --format=markdown`.
#
# Used by:
#   - `make verify-drift` (local)
#   - .github/workflows/ci.yml verify-drift job (CI; emits ::error annotations)
#
# Set CI=1 (auto-set by GitHub Actions) to emit clickable annotations.
# Otherwise emits plain text diagnostics.

set -euo pipefail

# Per-run log for the Go-test checks; never a fixed /tmp path.
LOG=$(mktemp "${TMPDIR:-/tmp}/verify-drift.XXXXXX")
trap 'rm -f "$LOG"' EXIT

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

emit_error() {
    local file=$1
    local line=$2
    local message=$3
    if [ -n "${CI:-}" ]; then
        echo "::error file=${file},line=${line}::${message}"
    else
        echo "FAIL: ${file}:${line}: ${message}"
    fi
}

# ---------------------------------------------------------------------------
# Check 1 — OWASP compliance codegen up-to-date
# ---------------------------------------------------------------------------

echo "→ OWASP compliance codegen up-to-date"
go generate ./... > /dev/null
if ! git diff --exit-code -- src/compliance/owasp_agentic_generated.go > /dev/null; then
    emit_error \
        "src/compliance/owasp_agentic_generated.go" \
        1 \
        "out of sync with templates/owasp_agentic_2026.yaml. Run 'go generate ./...' locally and commit."
    exit 1
fi
echo "  OK"

# ---------------------------------------------------------------------------
# Check 2 — Go-version pins match go.mod
# ---------------------------------------------------------------------------

echo "→ Go-version pins match go.mod"
EXPECTED=$(awk '/^go [0-9]+\.[0-9]+/ {print $2; exit}' go.mod | cut -d. -f1-2)
if [ -z "$EXPECTED" ]; then
    emit_error "go.mod" 1 "could not extract Go version directive"
    exit 1
fi
echo "  go.mod requires Go ${EXPECTED}"

FAIL=0

# Workflow files: any literal go-version: '1.X' must match. Workflows that
# use go-version-file: 'go.mod' have no literal pin, so they're skipped here
# automatically (the grep returns nothing).
for f in .github/workflows/*.yml; do
    [ -e "$f" ] || continue
    while IFS= read -r line; do
        actual=$(echo "$line" | grep -oE "[0-9]+\.[0-9]+" | head -1)
        if [ -n "$actual" ] && [ "$actual" != "$EXPECTED" ]; then
            line_num=$(grep -n "$line" "$f" 2>/dev/null | head -1 | cut -d: -f1)
            emit_error "$f" "${line_num:-1}" \
                "go-version pin '${actual}' does not match go.mod Go ${EXPECTED}. Use go-version-file: 'go.mod' instead."
            FAIL=1
        fi
    done < <(grep "^[[:space:]]*go-version:[[:space:]]*['\"]\?[0-9]" "$f" || true)
done

# Dockerfile FROM golang:X.Y must match.
if [ -f Dockerfile ] && grep -qE "^FROM golang:[0-9]+\.[0-9]+" Dockerfile; then
    actual=$(grep -oE "golang:[0-9]+\.[0-9]+" Dockerfile | head -1 | cut -d: -f2)
    if [ "$actual" != "$EXPECTED" ]; then
        line_num=$(grep -n "^FROM golang:" Dockerfile | head -1 | cut -d: -f1)
        emit_error "Dockerfile" "${line_num:-1}" \
            "FROM golang:${actual} does not match go.mod Go ${EXPECTED}"
        FAIL=1
    fi
fi

if [ "$FAIL" -eq 0 ]; then
    echo "  All pins match."
fi

# ---------------------------------------------------------------------------
# Check 3 — OWASP YAML id resolution (v0.10.0 #179)
# ---------------------------------------------------------------------------
#
# Delegates to a Go test that imports the src/attacks/all barrel to
# populate attacks.DefaultRegistry, then walks the YAML's
# attack_techniques.id entries asserting each resolves. The test itself
# emits clear failure messages with "did you mean…?" hints.

echo "→ OWASP YAML ↔ code id resolution"
# Per-check tracking so this check's success line isn't suppressed when
# an earlier check (e.g., Go-pin mismatch in check 2) set FAIL=1. Each
# check reports independently; FAIL aggregates for the script's exit code.
CHECK3_FAIL=0
if ! go test ./src/compliance/ -run TestOWASPYAML -count=1 > "$LOG" 2>&1; then
    cat "$LOG"
    if [ -n "${CI:-}" ]; then
        echo "::error file=templates/owasp_agentic_2026.yaml::OWASP YAML id resolution failed; see test output above"
    fi
    FAIL=1
    CHECK3_FAIL=1
fi
if [ "$CHECK3_FAIL" -eq 0 ]; then
    echo "  All YAML ids resolve."
fi

# ---------------------------------------------------------------------------
# Check 4 — version strings agree (v0.14.3)
# ---------------------------------------------------------------------------
# VERSION is the source of truth. The binary's default currentVersion, the
# README badge and the newest released CHANGELOG heading must all match it.

echo "→ Version strings agree with VERSION"
WANT=$(tr -d '[:space:]' < VERSION)
CHECK4_FAIL=0
GO_VER=$(sed -n 's/^[[:space:]]*currentVersion = "\([^"]*\)".*/\1/p' src/cmd/check_version.go | head -1)
# Shields.io writes a literal "-" as "--"; the badge ends in -<color>.svg.
BADGE_VER=$(sed -n 's/.*badge\/version-v\(.*\)-[A-Za-z]*\.svg.*/\1/p' README.md | head -1 | sed 's/--/-/g')
LOG_VER=$(sed -n 's/^## \[\([0-9][0-9A-Za-z.+-]*\)\].*/\1/p' CHANGELOG.md | head -1)
for pair in "src/cmd/check_version.go:$GO_VER" "README.md:$BADGE_VER" "CHANGELOG.md:$LOG_VER"; do
    f=${pair%%:*}; v=${pair#*:}
    if [ "$v" != "$WANT" ]; then
        emit_error "$f" 1 "version '${v:-missing}' does not match VERSION ($WANT)"
        FAIL=1
        CHECK4_FAIL=1
    fi
done
if [ "$CHECK4_FAIL" -eq 0 ]; then
    echo "  OK ($WANT)"
fi

# ---------------------------------------------------------------------------
# Check 5 — docs/modules.md matches the registry
# ---------------------------------------------------------------------------
# The module index is generated from the registry and attacks.Catalog (whose
# gate/capability claims src/attacks/all/catalog_test.go checks).

echo "→ docs/modules.md matches the registry"
if ! go test ./src/cmd/ -run 'TestModulesDocUpToDate' -count=1 > "$LOG" 2>&1; then
    cat "$LOG"
    emit_error "docs/modules.md" 1 "out of date with the attack registry. Run 'make modules-doc' and commit."
    FAIL=1
else
    echo "  OK"
fi

exit "$FAIL"
