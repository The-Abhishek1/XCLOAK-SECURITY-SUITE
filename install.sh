#!/usr/bin/env bash
# Local source-build / Quickstart helper for developers.
#
# This is NOT the production one-line installer. Production and trial installs
# use the signed release bundle:
#   curl -fsSL https://xcloak.tech/install.sh | sudo bash
#   # repository source: scripts/get-xcloak.sh
#
# Flags here are incompatible with the website installer (--host/--local/--version).
# Commands: install | start | stop | status | logs | setup-code
set -euo pipefail
umask 077

fail() { printf 'XCloak: %s\n' "$*" >&2; exit 1; }
command_name=${1:-install}
case "$command_name" in
  install|start|stop|status|logs|setup-code) ;;
  -h|--help|help)
    printf 'Usage: bash install.sh [install|start|stop|status|logs|setup-code]\n'
    printf 'Local source-build helper only. Production installs use scripts/get-xcloak.sh or https://xcloak.tech/install.sh.\n'
    exit ;;
  *) fail "Unknown command: $command_name. Run bash install.sh --help." ;;
esac

if [[ -f "${BASH_SOURCE[0]:-}" ]]; then
  cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
elif [[ ! -f docker-compose.quickstart.yml ]]; then
  if [[ ! -d XCLOAK-SECURITY-SUITE/.git ]]; then
    [[ "$command_name" == install ]] || fail "Run this command from an existing XCloak checkout."
    git clone --depth 1 https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE.git XCLOAK-SECURITY-SUITE
  fi
  cd XCLOAK-SECURITY-SUITE
fi

[[ -f docker-compose.quickstart.yml ]] || fail "Quickstart Compose configuration is missing."
setup_code_file=.quickstart-setup-code
if [[ "$command_name" == setup-code ]]; then
  [[ -s "$setup_code_file" ]] || fail "Run bash install.sh first to create a setup code."
  cat -- "$setup_code_file"
  exit
fi
docker compose version >/dev/null 2>&1 || fail "Install Docker Engine and the Docker Compose plugin."
docker info >/dev/null 2>&1 || fail "Docker is unavailable. Check the daemon and your Docker permissions."

settings=.env.quickstart
compose_options=(-f docker-compose.quickstart.yml)
if [[ -f .env ]]; then
  compose_options+=(--env-file .env)
fi
compose() {
  local setup_hash='' code env_options=()
  if [[ -f "$settings" ]]; then
    env_options+=(--env-file "$settings")
  fi
  if [[ -f "$setup_code_file" ]]; then
    code=$(cat -- "$setup_code_file")
    [[ "$code" =~ ^[a-f0-9]{48}$ ]] || fail "The Quickstart setup code is invalid."
    setup_hash=$(printf '%s' "$code" | sha256sum)
    setup_hash=${setup_hash%% *}
  fi
  QUICKSTART_SETUP_CODE_SHA256="$setup_hash" docker compose "${compose_options[@]}" "${env_options[@]}" "$@"
}

if [[ "$command_name" == install || "$command_name" == start ]]; then
  # Keep state setup and the Compose operation serialized for this checkout.
  exec 9>.quickstart.lock
  flock -x 9
  existing_postgres=$(compose ps --all --quiet postgres)
  if [[ -n "$existing_postgres" ]]; then
    old_mount=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/postgresql/data"}}{{.Destination}}{{end}}{{end}}' "$existing_postgres")
    if [[ -n "$old_mount" ]]; then
      fail "Export the existing PostgreSQL database before upgrading. See the old PostgreSQL volume section in docs/deployment-guide.md."
    fi
  fi
  if [[ ! -f "$settings" ]]; then
    command -v openssl >/dev/null || fail "Install OpenSSL to generate local credentials."
    existing_backend=$(compose ps --all --quiet backend)
    previous_secret() {
      local key=$1 bytes=$2
      if [[ -n "$existing_backend" ]]; then
        docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$existing_backend" |
          awk -v key="$key" 'index($0,key "=")==1 {print substr($0,length(key)+2)}'
      else
        openssl rand -hex "$bytes"
      fi
    }
    jwt_secret=${JWT_SECRET:-$(previous_secret JWT_SECRET 32)}
    metrics_token=${METRICS_TOKEN:-$(previous_secret METRICS_TOKEN 16)}
    [[ -n "$jwt_secret" ]] || jwt_secret=$(openssl rand -hex 32)
    [[ -n "$metrics_token" ]] || metrics_token=$(openssl rand -hex 16)
    temporary=$(mktemp "$settings.XXXXXX")
    trap 'rm -f -- "$temporary"' EXIT
    quote_setting() {
      local name=$1 value=$2
      [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || fail "$name must occupy one line."
      printf "%s='%s'\n" "$name" "${value//\'/\\\'}"
    }
    {
      quote_setting JWT_SECRET "$jwt_secret"
      quote_setting METRICS_TOKEN "$metrics_token"
    } > "$temporary"
    mv -- "$temporary" "$settings"
  fi
  if [[ ! -f "$setup_code_file" ]]; then
    command -v openssl >/dev/null || fail "Install OpenSSL to generate the setup code."
    temporary=$(mktemp "$setup_code_file.XXXXXX")
    trap 'rm -f -- "$temporary"' EXIT
    openssl rand -hex 24 > "$temporary"
    mv -- "$temporary" "$setup_code_file"
  fi
fi

case "$command_name" in
  install)
    # Build one Compose service at a time on small development laptops.
    export COMPOSE_PARALLEL_LIMIT=${COMPOSE_PARALLEL_LIMIT:-1}
    compose up --detach --build --wait --wait-timeout 240 ;;
  start) compose up --detach --no-build --wait --wait-timeout 240 ;;
  stop) compose stop; exit ;;
  status) compose ps --all; exit ;;
  logs) compose logs --tail 100; exit ;;
esac

printf 'Dashboard  http://localhost:3000\nAPI health http://localhost:8080/api/health\n'
printf 'For first-time setup, run bash install.sh setup-code and open http://localhost:3000/setup.\n'
printf 'Use bash install.sh stop to pause the trial.\n'
