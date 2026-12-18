#!/usr/bin/env bash
# Mint or verify an offline Ed25519-signed XCloak Security Suite commercial license key.
# Loads LICENSE_SIGNING_KEY / LICENSE_PUBLIC_KEY from $XCLOAK_LICENSE_ENV or
# ~/Personal/XCloak-Security-Suite/license-ed25519.env (never stored in git).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${XCLOAK_LICENSE_ENV:-$HOME/Personal/XCloak-Security-Suite/license-ed25519.env}"

if [[ -z "${LICENSE_SIGNING_KEY:-}" ]]; then
  if [[ -f "$ENV_FILE" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "$ENV_FILE"
    set +a
  else
    echo "error: LICENSE_SIGNING_KEY not set and $ENV_FILE not found." >&2
    exit 1
  fi
fi

cd "$ROOT_DIR/xcloak-platform/backend"
exec go run ./cmd/license-mint "$@"
