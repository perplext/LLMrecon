#!/usr/bin/env bash
# Print the CHANGELOG.md section for one version (without its heading).
# Usage: scripts/changelog-section.sh 0.16.0 [CHANGELOG.md]
# Exits 1 when the version has no section. Used by .github/workflows/release.yml.
set -euo pipefail
ver="${1#v}"
file="${2:-CHANGELOG.md}"
awk -v ver="$ver" '
  /^## \[/ { if (found) exit; if (index($0, "## [" ver "]") == 1) { found = 1; next } }
  found { print }
  END { if (!found) exit 1 }
' "$file"
