#!/usr/bin/env bash
# Verify Xcloak Security Suite release artifacts using:
#   1. Ed25519 detached signatures (.sig) over SHA-256 digests (via OpenSSL)
#   2. Unified SHA256SUMS.txt checksums (via sha256sum / shasum)
#   3. Optional GitHub Sigstore SLSA build provenance & SBOM attestations (via gh)
#
# Examples:
#   ./scripts/verify-release.sh --file xcloak-agent-linux-amd64
#   ./scripts/verify-release.sh --dir ./downloaded-release-assets
#   ./scripts/verify-release.sh --dir ./downloaded-release-assets --attestation
#   ./scripts/verify-release.sh --tag v1.2.0 --file xcloak-agent-install
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)
REPO_SLUG="The-Abhishek1/XCLOAK-SECURITY-SUITE"
PUBKEY_FILE="$REPO_ROOT/release-signing.pub"

MODE=""
TARGET_FILE=""
TARGET_SIG=""
TARGET_DIR=""
TAG=""
CHECK_ATTESTATION=0

usage() {
  cat <<'EOF'
Usage: verify-release.sh [options]

Options:
  --file PATH         Verify a single downloaded artifact (expects PATH.sig unless --sig is set)
  --sig PATH          Path to detached base64url Ed25519 .sig file (optional with --file)
  --dir PATH          Verify SHA256SUMS.txt (and SHA256SUMS.txt.sig + any *.sig) inside a directory
  --tag VERSION       Download SHA256SUMS.txt (and --file if specified) from GitHub Releases into a temp dir and verify
  --pub PATH          Path to Ed25519 PEM public key (default: ./release-signing.pub)
  --attestation       Also verify GitHub Sigstore SLSA provenance via `gh attestation verify`
  -h, --help          Show this help message
EOF
}

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

while (( $# )); do
  case "$1" in
    --file)        TARGET_FILE=$2; MODE="${MODE:-file}"; shift 2 ;;
    --sig)         TARGET_SIG=$2; shift 2 ;;
    --dir)         TARGET_DIR=$2; MODE="dir"; shift 2 ;;
    --tag)         TAG=$2; shift 2 ;;
    --pub)         PUBKEY_FILE=$2; shift 2 ;;
    --attestation) CHECK_ATTESTATION=1; shift ;;
    -h|--help)     usage; exit 0 ;;
    *)             fail "Unknown option: $1" ;;
  esac
done

[[ -r "$PUBKEY_FILE" ]] || fail "Public key not found: $PUBKEY_FILE"
command -v openssl >/dev/null || fail "openssl is required for Ed25519 signature verification."

sha256_check() {
  local sums_file="$1"
  if command -v sha256sum >/dev/null; then
    sha256sum -c --ignore-missing "$sums_file"
  elif command -v shasum >/dev/null; then
    shasum -a 256 -c --ignore-missing "$sums_file"
  else
    fail "sha256sum or shasum is required."
  fi
}

verify_ed25519() {
  local artifact="$1"
  local sigfile="$2"
  [[ -r "$artifact" ]] || fail "Artifact not readable: $artifact"
  [[ -r "$sigfile" ]]  || fail "Signature file not readable: $sigfile"

  local sig tmpdir
  sig=$(tr -d '\r\n ' < "$sigfile")
  [[ "$sig" =~ ^[A-Za-z0-9_-]{86}$ ]] || fail "Malformed base64url Ed25519 signature in $sigfile"

  tmpdir=$(mktemp -d)
  trap 'rm -rf -- "$tmpdir"' RETURN
  openssl dgst -sha256 -binary "$artifact" > "$tmpdir/digest"
  printf '%s==' "$sig" | tr '_-' '/+' | base64 -d > "$tmpdir/sig.bin"
  openssl pkeyutl -verify -pubin -inkey "$PUBKEY_FILE" -rawin \
    -in "$tmpdir/digest" -sigfile "$tmpdir/sig.bin" >/dev/null 2>&1 ||
    fail "Ed25519 signature mismatch for $(basename "$artifact")"
  pass "Ed25519 signature verified: $(basename "$artifact")"
}

verify_attestation() {
  local artifact="$1"
  command -v gh >/dev/null || fail "--attestation requires the GitHub CLI (gh)."
  gh attestation verify "$artifact" --repo "$REPO_SLUG" >/dev/null ||
    fail "Sigstore SLSA attestation verification failed for $(basename "$artifact")"
  pass "Sigstore SLSA build provenance verified: $(basename "$artifact")"
}

if [[ -n "$TAG" ]]; then
  command -v curl >/dev/null || fail "curl is required when using --tag."
  WORK_DIR=$(mktemp -d)
  trap 'rm -rf -- "$WORK_DIR"' EXIT
  BASE_URL="https://github.com/$REPO_SLUG/releases/download/$TAG"
  if [[ -n "$TARGET_FILE" ]]; then
    name=$(basename "$TARGET_FILE")
    curl -fsSL "$BASE_URL/$name" -o "$WORK_DIR/$name"
    curl -fsSL "$BASE_URL/$name.sig" -o "$WORK_DIR/$name.sig"
    verify_ed25519 "$WORK_DIR/$name" "$WORK_DIR/$name.sig"
    if curl -fsSL "$BASE_URL/SHA256SUMS.txt" -o "$WORK_DIR/SHA256SUMS.txt" 2>/dev/null; then
      if curl -fsSL "$BASE_URL/SHA256SUMS.txt.sig" -o "$WORK_DIR/SHA256SUMS.txt.sig" 2>/dev/null; then
        verify_ed25519 "$WORK_DIR/SHA256SUMS.txt" "$WORK_DIR/SHA256SUMS.txt.sig"
      fi
      if grep -q "  $name\$" "$WORK_DIR/SHA256SUMS.txt"; then
        (cd "$WORK_DIR" && sha256_check SHA256SUMS.txt)
        pass "SHA-256 checksum verified: $name"
      fi
    fi
    if [[ "$CHECK_ATTESTATION" == "1" ]]; then
      verify_attestation "$WORK_DIR/$name"
    fi
    exit 0
  else
    curl -fsSL "$BASE_URL/SHA256SUMS.txt" -o "$WORK_DIR/SHA256SUMS.txt"
    if curl -fsSL "$BASE_URL/SHA256SUMS.txt.sig" -o "$WORK_DIR/SHA256SUMS.txt.sig" 2>/dev/null; then
      verify_ed25519 "$WORK_DIR/SHA256SUMS.txt" "$WORK_DIR/SHA256SUMS.txt.sig"
      pass "Downloaded and verified signed SHA256SUMS.txt for $TAG"
    else
      fail "SHA256SUMS.txt.sig not found on release $TAG (pass --file <asset> to verify an individually signed asset)."
    fi
    exit 0
  fi
fi

case "$MODE" in
  file)
    sig="${TARGET_SIG:-$TARGET_FILE.sig}"
    verify_ed25519 "$TARGET_FILE" "$sig"
    if [[ "$CHECK_ATTESTATION" == "1" ]]; then
      verify_attestation "$TARGET_FILE"
    fi
    ;;
  dir)
    [[ -d "$TARGET_DIR" ]] || fail "Directory not found: $TARGET_DIR"
    verified_any=0
    if [[ -f "$TARGET_DIR/SHA256SUMS.txt.sig" ]]; then
      verify_ed25519 "$TARGET_DIR/SHA256SUMS.txt" "$TARGET_DIR/SHA256SUMS.txt.sig"
      verified_any=1
    fi
    if [[ -f "$TARGET_DIR/SHA256SUMS.txt" ]]; then
      (cd "$TARGET_DIR" && sha256_check SHA256SUMS.txt)
      pass "SHA256SUMS.txt checksums verified"
      verified_any=1
    fi
    for sigfile in "$TARGET_DIR"/*.sig; do
      [[ -e "$sigfile" ]] || break
      base="${sigfile%.sig}"
      [[ "$(basename "$base")" == "SHA256SUMS.txt" ]] && continue
      [[ -f "$base" ]] || continue
      verify_ed25519 "$base" "$sigfile"
      if [[ "$CHECK_ATTESTATION" == "1" ]]; then
        verify_attestation "$base"
      fi
      verified_any=1
    done
    [[ "$verified_any" == "1" ]] || fail "No SHA256SUMS.txt or .sig files found in $TARGET_DIR"
    ;;
  *)
    usage
    exit 2
    ;;
esac
