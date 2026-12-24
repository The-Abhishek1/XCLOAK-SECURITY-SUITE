#!/usr/bin/env bash
# Xcloak Security Suite — Official One-Line Self-Hosted Installer
#
# Usage:
#   Production (automatic HTTPS):
#     curl -fsSL https://xcloak.tech/install.sh | sudo bash -s -- --host xcloak.company.com
#
#   Production with commercial license key:
#     curl -fsSL https://xcloak.tech/install.sh | sudo bash -s -- --host xcloak.company.com --license "xlk_v1...."
#
#   Instant local / single-VM trial (https://localhost:8443):
#     curl -fsSL https://xcloak.tech/install.sh | sudo bash -s -- --local
#
#   Interactive (prompts for hostname or local trial):
#     curl -fsSL https://xcloak.tech/install.sh | sudo bash
#
# Fallback release tag: keep DEFAULT_VERSION in sync with
# scripts/DEFAULT_INSTALL_VERSION. Bump both when publishing a new release.
# This script is the repository source for the website installer; do not
# confuse it with the repo-root install.sh local source-build helper.
set -euo pipefail
umask 077

# Pinned Xcloak Security Suite Ed25519 Release Signing Public Key (release-signing.pub)
RELEASE_SIGNING_PUBKEY_PEM='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAw1NeO95MlptoW6eCHteySWZ755/nMb6EEk2c/jAEO5s=
-----END PUBLIC KEY-----'

REPO="${XCLOAK_REPO:-The-Abhishek1/XCLOAK-SECURITY-SUITE}"
DEFAULT_VERSION="v1.2.0"
VERSION="${XCLOAK_VERSION:-}"
HOST=""
TLS=""
BIND="0.0.0.0"
HTTP_PORT="80"
HTTPS_PORT="443"
PROJECT="xcloak"
LICENSE_KEY="${XCLOAK_LICENSE_KEY:-}"
LOCAL_MODE="false"

info()  { printf '\033[1;36m[xcloak]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[xcloak]\033[0m %s\n' "$*" >&2; }
fail()  { printf '\033[1;31m[xcloak]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Xcloak Security Suite — Self-Hosted Installer

Options:
  --host HOST        Public DNS hostname for automatic Let's Encrypt HTTPS (e.g. xcloak.company.com)
  --local            Install for local/single-machine evaluation on https://localhost:8443
  --license KEY      Optional commercial Ed25519 license key (xlk_v1.*)
  --version TAG      Specific release tag to install (default: latest release)
  --tls MODE         public (default) or internal
  --bind IP          Bind address (default: 0.0.0.0; 127.0.0.1 with --local)
  --http-port PORT   HTTP port (default: 80; 8088 with --local)
  --https-port PORT  HTTPS port (default: 443; 8443 with --local)
  --project NAME     Docker Compose project name (default: xcloak)
  -h, --help         Show this help
EOF
}

while (( $# )); do
  case "$1" in
    --host)       [[ $# -ge 2 ]] || fail "Missing value for --host"; HOST="$2"; shift 2 ;;
    --local)      LOCAL_MODE="true"; shift ;;
    --license)    [[ $# -ge 2 ]] || fail "Missing value for --license"; LICENSE_KEY="$2"; shift 2 ;;
    --version)    [[ $# -ge 2 ]] || fail "Missing value for --version"; VERSION="$2"; shift 2 ;;
    --tls)        [[ $# -ge 2 ]] || fail "Missing value for --tls"; TLS="$2"; shift 2 ;;
    --bind)       [[ $# -ge 2 ]] || fail "Missing value for --bind"; BIND="$2"; shift 2 ;;
    --http-port)  [[ $# -ge 2 ]] || fail "Missing value for --http-port"; HTTP_PORT="$2"; shift 2 ;;
    --https-port) [[ $# -ge 2 ]] || fail "Missing value for --https-port"; HTTPS_PORT="$2"; shift 2 ;;
    --project)    [[ $# -ge 2 ]] || fail "Missing value for --project"; PROJECT="$2"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    *)            fail "Unknown option: $1 (run with --help for usage)" ;;
  esac
done

[[ "$(uname -s)" == "Linux" ]] || fail "The self-hosted server installer targets Linux. See https://docs.xcloak.tech/security-suite/installation/"
[[ "$(id -u)" -eq 0 ]] || fail "Please run with sudo or as root (e.g. curl -fsSL https://xcloak.tech/install.sh | sudo bash)."

for cmd in curl tar sha256sum openssl; do
  command -v "$cmd" >/dev/null 2>&1 || fail "Missing required tool: $cmd. Install it and re-run."
done

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  fail "Docker Engine + Docker Compose plugin are required. Install Docker first:\n  curl -fsSL https://get.docker.com | sudo sh"
fi
docker info >/dev/null 2>&1 || fail "Docker daemon is not running. Start it with: sudo systemctl enable --now docker"

if [[ "$LOCAL_MODE" == "true" ]]; then
  HOST="${HOST:-localhost}"
  TLS="${TLS:-internal}"
  BIND="127.0.0.1"
  HTTP_PORT="8088"
  HTTPS_PORT="8443"
  PROJECT="xcloak-local"
elif [[ -z "$HOST" ]]; then
  if [[ -r /dev/tty ]]; then
    printf '\n'
    info "Xcloak Security Suite — Self-Hosted Setup"
    printf 'Enter your DNS hostname for automatic HTTPS (e.g. xcloak.company.com),\n'
    printf 'or press Enter for an instant local evaluation on https://localhost:8443: '
    read -r HOST </dev/tty || HOST=""
  fi
  if [[ -z "$HOST" ]]; then
    LOCAL_MODE="true"
    HOST="localhost"
    TLS="internal"
    BIND="127.0.0.1"
    HTTP_PORT="8088"
    HTTPS_PORT="8443"
    PROJECT="xcloak-local"
  else
    TLS="${TLS:-public}"
  fi
else
  TLS="${TLS:-public}"
fi

if [[ -z "$VERSION" ]]; then
  info "Resolving latest Xcloak release..."
  VERSION="$(curl -fsSL --proto '=https' --proto-redir '=https' "https://api.github.com/repos/${REPO}/releases?per_page=20" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\(v[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)".*/\1/p' | head -n 1 || true)"
  if [[ -z "$VERSION" ]]; then
    VERSION="$DEFAULT_VERSION"
    warn "Could not query GitHub releases API; defaulting to ${VERSION}."
  fi
fi

BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
ARCHIVE="xcloak-selfhost-${VERSION}.tar.gz"
SUMFILE="${ARCHIVE}.sha256"
SIGFILE="${ARCHIVE}.sig"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TMP_DIR"' EXIT

verify_ed25519() {
  local artifact="$1"
  local sigpath="$2"
  local sig
  sig="$(tr -d '\r\n ' < "$sigpath")"
  [[ "$sig" =~ ^[A-Za-z0-9_-]{86}$ ]] || fail "Malformed Ed25519 signature in ${SIGFILE}."
  printf '%s\n' "$RELEASE_SIGNING_PUBKEY_PEM" > "${TMP_DIR}/release-signing.pub"
  openssl dgst -sha256 -binary "$artifact" > "${TMP_DIR}/artifact.sha256.bin"
  printf '%s==' "$sig" | tr '_-' '/+' | base64 -d > "${TMP_DIR}/artifact.sig.bin"
  openssl pkeyutl -verify -pubin -inkey "${TMP_DIR}/release-signing.pub" -rawin \
    -in "${TMP_DIR}/artifact.sha256.bin" -sigfile "${TMP_DIR}/artifact.sig.bin" >/dev/null 2>&1 \
    || fail "Ed25519 signature verification failed for ${ARCHIVE}! Aborting install."
}

info "Downloading Xcloak Security Suite ${VERSION}..."
curl -fL --proto '=https' --proto-redir '=https' --progress-bar "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}" || \
  fail "Failed to download ${BASE_URL}/${ARCHIVE}. Check https://github.com/${REPO}/releases"
curl -fsSL --proto '=https' --proto-redir '=https' "${BASE_URL}/${SUMFILE}" -o "${TMP_DIR}/${SUMFILE}" || \
  fail "Failed to download checksum file ${BASE_URL}/${SUMFILE}."
curl -fsSL --proto '=https' --proto-redir '=https' "${BASE_URL}/${SIGFILE}" -o "${TMP_DIR}/${SIGFILE}" || \
  fail "Failed to download Ed25519 signature ${BASE_URL}/${SIGFILE}."

info "Verifying SHA-256 checksum and Ed25519 release signature..."
(cd "$TMP_DIR" && sha256sum -c "$SUMFILE") || fail "Checksum verification failed! Aborting install."
verify_ed25519 "${TMP_DIR}/${ARCHIVE}" "${TMP_DIR}/${SIGFILE}"

info "Extracting release bundle..."
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
BUNDLE_DIR="${TMP_DIR}/xcloak-selfhost-${VERSION}"
[[ -x "${BUNDLE_DIR}/xcloak-setup" ]] || fail "Bundle is missing xcloak-setup."

install -m 755 "${BUNDLE_DIR}/xcloak-setup" /usr/local/bin/xcloak-setup

STATE_DIR="${XCLOAK_STATE_DIR:-/opt/xcloak}"
if [[ -f "${STATE_DIR}/settings.env" ]]; then
  INSTALLED_VER="$(sed -n 's/^XCLOAK_RELEASE_VERSION=//p' "${STATE_DIR}/current/release.env" 2>/dev/null || true)"
  if [[ "$INSTALLED_VER" == "$VERSION" ]]; then
    info "Xcloak ${VERSION} is already installed — ensuring services are running..."
    "${BUNDLE_DIR}/xcloak-setup" start
  else
    info "Existing Xcloak installation detected (${INSTALLED_VER:-unknown}) — backing up and upgrading to ${VERSION}..."
    "${BUNDLE_DIR}/xcloak-setup" upgrade
  fi
  DASH_URL="$(sed -n 's/^XCLOAK_URL=//p' "${STATE_DIR}/settings.env" 2>/dev/null || printf 'https://%s' "$HOST")"
  SETUP_PENDING="false"
  CURL_CA_ARGS=()
  if [[ -f "${STATE_DIR}/ca.crt" ]]; then
    CURL_CA_ARGS=(--cacert "${STATE_DIR}/ca.crt")
  fi
  if curl -fsS "${CURL_CA_ARGS[@]}" --max-time 3 "${DASH_URL}/api/auth/setup" 2>/dev/null | grep -q '"enabled"[[:space:]]*:[[:space:]]*true'; then
    SETUP_PENDING="true"
  fi
  printf '\n'
  printf '================================================================================\n'
  printf '  Xcloak Security Suite %s is LIVE!\n' "$VERSION"
  printf '================================================================================\n'
  if [[ "$SETUP_PENDING" == "true" ]]; then
    SETUP_CODE="$(/usr/local/bin/xcloak-setup setup-code 2>/dev/null || true)"
    printf '  Setup URL:   %s/setup\n' "$DASH_URL"
    if [[ -n "$SETUP_CODE" ]]; then
      printf '  Setup Code:  %s\n' "$SETUP_CODE"
    else
      printf '  Setup Code:  run "sudo xcloak-setup setup-code"\n'
    fi
  else
    printf '  Console URL: %s\n' "$DASH_URL"
  fi
  if [[ -f "${STATE_DIR}/ca.crt" ]]; then
    printf '  Local CA:    %s/ca.crt\n' "$STATE_DIR"
    printf '  Browser TLS: Local trial uses a private self-signed CA. Click "Advanced -> Proceed"\n'
    printf '               in your browser, or use --host your.domain.com for automatic Let'\''s Encrypt.\n'
  fi
  printf '  Backups:     %s/backups/\n' "$STATE_DIR"
  printf '  Manage:      sudo xcloak-setup status | backup | logs | upgrade | auto-update\n'
  printf '================================================================================\n'
  exit 0
fi

INSTALL_ARGS=(
  install
  --host "$HOST"
  --tls "$TLS"
  --bind "$BIND"
  --http-port "$HTTP_PORT"
  --https-port "$HTTPS_PORT"
  --project "$PROJECT"
)
if [[ -n "$LICENSE_KEY" ]]; then
  INSTALL_ARGS+=(--license "$LICENSE_KEY")
fi

info "Starting Xcloak Security Suite (${HOST}, TLS: ${TLS})..."
"${BUNDLE_DIR}/xcloak-setup" "${INSTALL_ARGS[@]}"

if [[ "$TLS" == "internal" && -f "${STATE_DIR}/ca.crt" ]]; then
  if command -v update-ca-certificates >/dev/null 2>&1; then
    install -m 644 "${STATE_DIR}/ca.crt" /usr/local/share/ca-certificates/xcloak-local.crt || true
    if update-ca-certificates >/dev/null 2>&1; then
      info "Installed local CA certificate into system trust store."
    else
      warn "Could not refresh system CA store automatically (agents can still pass --ca ${STATE_DIR}/ca.crt)."
    fi
  elif command -v update-ca-trust >/dev/null 2>&1; then
    install -m 644 "${STATE_DIR}/ca.crt" /etc/pki/ca-trust/source/anchors/xcloak-local.crt || true
    if update-ca-trust extract >/dev/null 2>&1; then
      info "Installed local CA certificate into system trust store."
    else
      warn "Could not refresh system CA store automatically (agents can still pass --ca ${STATE_DIR}/ca.crt)."
    fi
  fi
  # Also trust the local CA in the invoking user's Chrome/Brave/Chromium NSS database if certutil is available.
  if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]] && command -v certutil >/dev/null 2>&1; then
    USER_HOME="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6 || true)"
    if [[ -n "$USER_HOME" && -d "${USER_HOME}/.pki/nssdb" ]]; then
      if su -s /bin/sh "$SUDO_USER" -c 'certutil -d "sql:$1/.pki/nssdb" -D -n "Xcloak Local CA" >/dev/null 2>&1 || true; certutil -d "sql:$1/.pki/nssdb" -A -t "CT,C,C" -n "Xcloak Local CA" -i /dev/stdin' -- _ "$USER_HOME" < "${STATE_DIR}/ca.crt" >/dev/null 2>&1; then
        info "Installed local CA certificate into ${SUDO_USER}'s browser trust store (NSS)."
      fi
    fi
  fi
fi

SETUP_CODE="$(/usr/local/bin/xcloak-setup setup-code 2>/dev/null || true)"
if [[ "$HTTPS_PORT" == "443" ]]; then
  DASH_URL="https://${HOST}"
else
  DASH_URL="https://${HOST}:${HTTPS_PORT}"
fi

printf '\n'
printf '================================================================================\n'
printf '  Xcloak Security Suite %s is LIVE!\n' "$VERSION"
printf '================================================================================\n'
printf '  Setup URL:   %s/setup\n' "$DASH_URL"
if [[ -n "$SETUP_CODE" ]]; then
  printf '  Setup Code:  %s\n' "$SETUP_CODE"
else
  printf '  Setup Code:  run "sudo xcloak-setup setup-code"\n'
fi
if [[ "$TLS" == "internal" ]]; then
  printf '  Local CA:    %s/ca.crt\n' "$STATE_DIR"
  printf '  Browser TLS: Local trial uses a private self-signed CA. If your browser warns\n'
  printf '               "Your connection is not private", click Advanced -> Proceed to %s\n' "$HOST"
  printf '               (or import %s/ca.crt). Production --host installs use Let'\''s Encrypt.\n' "$STATE_DIR"
fi
if [[ -n "$LICENSE_KEY" ]]; then
  printf '  Edition:     Commercial License configured (offline Ed25519 verified)\n'
else
  printf '  Edition:     Community (BUSL-1.1, up to 10 endpoints & 3 users; converts to AGPL-3.0 on the Change Date)\n'
  printf '  Upgrade:     Activate a commercial key anytime in Settings -> Billing & License\n'
fi
printf '\n'
printf '  Next 3 Steps:\n'
printf '    1. Open %s/setup and create your first admin account using the Setup Code.\n' "$DASH_URL"
printf '    2. Open Deploy Agent (/agents/onboard) to enroll Linux, Windows, macOS, or Android endpoints.\n'
printf '    3. Manage your server anytime with: sudo xcloak-setup status | backup | logs | upgrade\n'
printf '\n'
printf '  Docs: https://docs.xcloak.tech/security-suite/  |  Support: support@xcloak.tech\n'
printf '================================================================================\n'
