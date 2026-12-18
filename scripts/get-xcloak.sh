#!/usr/bin/env bash
# XCloak Security Suite — Official One-Line Self-Hosted Installer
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
set -euo pipefail

REPO="${XCLOAK_REPO:-The-Abhishek1/XCLOAK-SECURITY-SUITE}"
DEFAULT_VERSION="v1.0.0"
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
XCloak Security Suite — Self-Hosted Installer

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
    info "XCloak Security Suite — Self-Hosted Setup"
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
  info "Resolving latest XCloak release..."
  VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases?per_page=20" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\(v[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)".*/\1/p' | head -n 1 || true)"
  if [[ -z "$VERSION" ]]; then
    VERSION="$DEFAULT_VERSION"
    warn "Could not query GitHub releases API; defaulting to ${VERSION}."
  fi
fi

BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
ARCHIVE="xcloak-selfhost-${VERSION}.tar.gz"
SUMFILE="${ARCHIVE}.sha256"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TMP_DIR"' EXIT

info "Downloading XCloak Security Suite ${VERSION}..."
curl -fL --progress-bar "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}" || \
  fail "Failed to download ${BASE_URL}/${ARCHIVE}. Check https://github.com/${REPO}/releases"
curl -fsSL "${BASE_URL}/${SUMFILE}" -o "${TMP_DIR}/${SUMFILE}" || \
  fail "Failed to download checksum file ${BASE_URL}/${SUMFILE}."

info "Verifying SHA-256 checksum..."
(cd "$TMP_DIR" && sha256sum -c "$SUMFILE") || fail "Checksum verification failed! Aborting install."

info "Extracting release bundle..."
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
BUNDLE_DIR="${TMP_DIR}/xcloak-selfhost-${VERSION}"
[[ -x "${BUNDLE_DIR}/xcloak-setup" ]] || fail "Bundle is missing xcloak-setup."

install -m 755 "${BUNDLE_DIR}/xcloak-setup" /usr/local/bin/xcloak-setup

STATE_DIR="${XCLOAK_STATE_DIR:-/opt/xcloak}"
if [[ -f "${STATE_DIR}/settings.env" ]]; then
  INSTALLED_VER="$(sed -n 's/^XCLOAK_RELEASE_VERSION=//p' "${STATE_DIR}/current/release.env" 2>/dev/null || true)"
  if [[ "$INSTALLED_VER" == "$VERSION" ]]; then
    info "XCloak ${VERSION} is already installed — ensuring services are running..."
    "${BUNDLE_DIR}/xcloak-setup" start
  else
    info "Existing XCloak installation detected (${INSTALLED_VER:-unknown}) — backing up and upgrading to ${VERSION}..."
    "${BUNDLE_DIR}/xcloak-setup" upgrade
  fi
  DASH_URL="$(sed -n 's/^XCLOAK_URL=//p' "${STATE_DIR}/settings.env" 2>/dev/null || printf 'https://%s' "$HOST")"
  printf '\n'
  printf '================================================================================\n'
  printf '  XCloak Security Suite %s is LIVE!\n' "$VERSION"
  printf '================================================================================\n'
  printf '  Console URL: %s\n' "$DASH_URL"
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

info "Starting XCloak Security Suite (${HOST}, TLS: ${TLS})..."
"${BUNDLE_DIR}/xcloak-setup" "${INSTALL_ARGS[@]}"

if [[ "$TLS" == "internal" && -f /opt/xcloak/ca.crt ]]; then
  if command -v update-ca-certificates >/dev/null 2>&1; then
    install -m 644 /opt/xcloak/ca.crt /usr/local/share/ca-certificates/xcloak-local.crt
    update-ca-certificates >/dev/null 2>&1 && info "Installed local CA certificate into system trust store."
  elif command -v update-ca-trust >/dev/null 2>&1; then
    install -m 644 /opt/xcloak/ca.crt /etc/pki/ca-trust/source/anchors/xcloak-local.crt
    update-ca-trust extract >/dev/null 2>&1 && info "Installed local CA certificate into system trust store."
  fi
fi

SETUP_CODE="$(/usr/local/bin/xcloak-setup setup-code)"
if [[ "$HTTPS_PORT" == "443" ]]; then
  DASH_URL="https://${HOST}"
else
  DASH_URL="https://${HOST}:${HTTPS_PORT}"
fi

printf '\n'
printf '================================================================================\n'
printf '  XCloak Security Suite %s is LIVE!\n' "$VERSION"
printf '================================================================================\n'
printf '  Setup URL:   %s/setup\n' "$DASH_URL"
printf '  Setup Code:  %s\n' "$SETUP_CODE"
if [[ -n "$LICENSE_KEY" ]]; then
  printf '  Edition:     Commercial License configured (offline Ed25519 verified)\n'
else
  printf '  Edition:     Community (AGPL-3.0, up to 10 endpoints & 3 users)\n'
  printf '  Upgrade:     Activate a commercial key anytime in Settings -> Billing & License\n'
fi
printf '\n'
printf '  Next 3 Steps:\n'
printf '    1. Open %s/setup and create your first admin account using the Setup Code.\n' "$DASH_URL"
printf '    2. Open Deploy Agent (/agents/onboard) to enroll Linux, Windows, or Android endpoints.\n'
printf '    3. Manage your server anytime with: sudo xcloak-setup status | backup | logs | upgrade\n'
printf '\n'
printf '  Docs: https://docs.xcloak.tech/security-suite/  |  Support: support@xcloak.tech\n'
printf '================================================================================\n'
