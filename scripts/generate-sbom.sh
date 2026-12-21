#!/usr/bin/env bash
# Generate CycloneDX 1.5 (JSON) and SPDX 2.3 (JSON) Software Bills of Materials
# (SBOMs) for Xcloak Security Suite (Go backend, Go desktop agent, Next.js
# frontend, and Flutter mobile agent).
#
# Uses local `syft` if installed, otherwise falls back to the pinned
# `anchore/syft` container image via Docker.
#
# Usage:
#   ./scripts/generate-sbom.sh [VERSION] [OUTPUT_DIR]
#   ./scripts/generate-sbom.sh v1.2.0 dist/sbom
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)
VERSION="${1:-$(git -C "$REPO_ROOT" describe --tags --always 2>/dev/null || echo dev)}"
OUT_DIR="${2:-$REPO_ROOT/dist/sbom}"
SYFT_IMAGE="anchore/syft:v1.20.0"

mkdir -p "$OUT_DIR"

run_syft() {
  local target="$1"
  local format="$2"
  local out_file="$3"
  if command -v syft >/dev/null 2>&1; then
    syft "dir:$target" -o "${format}=${out_file}"
  elif command -v docker >/dev/null 2>&1; then
    local rel_target rel_out
    rel_target=$(python3 -c 'import os,sys; print(os.path.relpath(sys.argv[1], sys.argv[2]))' "$target" "$REPO_ROOT")
    rel_out=$(python3 -c 'import os,sys; print(os.path.relpath(sys.argv[1], sys.argv[2]))' "$out_file" "$REPO_ROOT")
    docker run --rm \
      -v "$REPO_ROOT:/src:ro" \
      -v "$OUT_DIR:/out" \
      "$SYFT_IMAGE" \
      "dir:/src/${rel_target}" -o "${format}=/out/$(basename "$rel_out")"
  else
    echo "ERROR: install syft (https://github.com/anchore/syft) or Docker to generate SBOMs." >&2
    exit 1
  fi
}

echo "Generating SBOMs for Xcloak Security Suite (${VERSION}) -> ${OUT_DIR}"

# Unified full-suite SBOM (CycloneDX 1.5 + SPDX 2.3)
run_syft "$REPO_ROOT" "cyclonedx-json" "$OUT_DIR/xcloak-${VERSION}-sbom.cdx.json"
run_syft "$REPO_ROOT" "spdx-json"      "$OUT_DIR/xcloak-${VERSION}-sbom.spdx.json"

# Per-component CycloneDX SBOMs for targeted compliance audits
run_syft "$REPO_ROOT/xcloak-platform/backend"  "cyclonedx-json" "$OUT_DIR/xcloak-backend-${VERSION}.cdx.json"
run_syft "$REPO_ROOT/xcloak-agent-desktop"     "cyclonedx-json" "$OUT_DIR/xcloak-agent-${VERSION}.cdx.json"
run_syft "$REPO_ROOT/xcloak-platform/frontend" "cyclonedx-json" "$OUT_DIR/xcloak-frontend-${VERSION}.cdx.json"
run_syft "$REPO_ROOT/xcloak-agent-mobile"      "cyclonedx-json" "$OUT_DIR/xcloak-mobile-${VERSION}.cdx.json"

(
  cd "$OUT_DIR"
  sha256sum ./*.json > "SBOM-SHA256SUMS.txt"
)

ls -lh "$OUT_DIR"
