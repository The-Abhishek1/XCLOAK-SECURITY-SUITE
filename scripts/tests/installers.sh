#!/usr/bin/env bash
# Verify installer state and error handling without starting containers.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/bin" "$scratch/quickstart" "$scratch/old" "$scratch/backup"
cp -- "$root/install.sh" "$root/docker-compose.quickstart.yml" "$scratch/quickstart/"
cp -- "$root/install.sh" "$root/docker-compose.quickstart.yml" "$scratch/old/"
export DOCKER_TRACE="$scratch/docker.log"
export PATH="$scratch/bin:$PATH"
unset JWT_SECRET METRICS_TOKEN

cat > "$scratch/bin/docker" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$DOCKER_TRACE"
if [[ "$*" == *'up --detach'* ]]; then
  printf 'setup digest %s\n' "${QUICKSTART_SETUP_CODE_SHA256:-}" >> "$DOCKER_TRACE"
fi
case "$*" in
  'compose up --help') printf '%s\n' '--wait-timeout' ;;
  'info --format {{.DockerRootDir}}') printf '%s\n' /tmp ;;
  'ps -aq '*|'volume ls -q '*) ;;
  *'exec -T postgres pg_dump '*) printf 'fixture database archive\n' ;;
  *'exec -T gateway tar -C /data -czf - .'*) printf 'fixture certificate archive\n' ;;
  *'exec -T gateway cat /data/caddy/'*) printf 'fixture CA\n' ;;
  'inspect '*pg-fixture) printf '%s\n' /var/lib/postgresql/data ;;
  'inspect '*backend-fixture)
    printf '%s\n' 'JWT_SECRET=previous-session-secret' 'METRICS_TOKEN=previous-metrics-token'
    ;;
  *)
    if [[ "$*" == *'ps --all --quiet postgres' && ${OLD_DATABASE:-0} == 1 ]]; then
      printf '%s\n' pg-fixture
    elif [[ "$*" == *'ps --all --quiet backend' && ${OLD_BACKEND:-0} == 1 ]]; then
      printf '%s\n' backend-fixture
    elif [[ "$*" == *'pg_restore '* && ${FAIL_RESTORE:-0} == 1 ]]; then
      exit 1
    fi ;;
esac
MOCK
cat > "$scratch/bin/df" <<'MOCK'
#!/bin/sh
printf '%s\n' 'Filesystem 1024-blocks Used Available Capacity Mounted on'   'fixture 12582912 1048576 11534336 9% /tmp'
MOCK
chmod +x "$scratch/bin/"{docker,df}

bash "$scratch/quickstart/install.sh" install >/dev/null
cp -- "$scratch/quickstart/.env.quickstart" "$scratch/first.env"
setup_code=$(bash "$scratch/quickstart/install.sh" setup-code)
[[ "$setup_code" =~ ^[a-f0-9]{48}$ ]]
setup_hash=$(printf '%s' "$setup_code" | sha256sum)
grep -Fq "setup digest ${setup_hash%% *}" "$DOCKER_TRACE"
bash "$scratch/quickstart/install.sh" stop
bash "$scratch/quickstart/install.sh" start >/dev/null
cmp "$scratch/first.env" "$scratch/quickstart/.env.quickstart"
[[ "$(bash "$scratch/quickstart/install.sh" setup-code)" == "$setup_code" ]]
[[ "$(stat -c '%a' "$scratch/quickstart/.quickstart-setup-code")" == 600 ]]
[[ "$(stat -c '%a' "$scratch/quickstart/.env.quickstart")" == 600 ]]
grep -Fq -- 'up --detach --no-build --wait' "$DOCKER_TRACE"
grep -Fq -- '--env-file .env.quickstart stop' "$DOCKER_TRACE"
if OLD_DATABASE=1 bash "$scratch/old/install.sh" install > "$scratch/error" 2>&1; then
  echo 'Old database migration guard failed' >&2
  exit 1
fi
grep -Fq 'Export the existing PostgreSQL database' "$scratch/error"
[[ ! -e "$scratch/old/.env.quickstart" ]]
OLD_BACKEND=1 bash "$scratch/old/install.sh" install >/dev/null
grep -Fq "JWT_SECRET='previous-session-secret'" "$scratch/old/.env.quickstart"
grep -Fq "METRICS_TOKEN='previous-metrics-token'" "$scratch/old/.env.quickstart"

cd -- "$scratch/backup"
cp -- "$root/deploy/self-hosted/"{compose.yaml,Caddyfile,init-role.sh} .
{
  printf '%s\n' 'XCLOAK_RELEASE_VERSION=v0.0.1-fixture' 'XCLOAK_RELEASE_URL=https://github.com/example/project/releases/tag/v0.0.1-fixture'
  for service in BACKEND FRONTEND POSTGRES REDIS CADDY; do
    printf 'XCLOAK_%s_IMAGE=sha256:%064d\n' "$service" 1
  done
} > release.env
printf 'XCLOAK_PROJECT=recovery-fixture\nXCLOAK_REPORT_DELIVERY_ENABLED=true\n' > settings.env
printf 'unused\n' > setup.code
printf 'synthetic archive\n' > database.dump
printf 'synthetic certificates\n' > certificates.tar.gz
sha256sum database.dump certificates.tar.gz settings.env setup.code compose.yaml Caddyfile release.env init-role.sh > SHA256SUMS
export XCLOAK_STATE_DIR="$scratch/recovery"
cp -- database.dump "$scratch/original"
printf 'altered\n' >> database.dump
if "$root/deploy/self-hosted/xcloak-setup" restore "$PWD" > "$scratch/error" 2>&1; then
  echo 'Altered backup was accepted' >&2
  exit 1
fi
grep -Fq 'Backup checksum verification failed' "$scratch/error"
[[ ! -e "$XCLOAK_STATE_DIR/settings.env" ]]
mv -- "$scratch/original" database.dump
if FAIL_RESTORE=1 "$root/deploy/self-hosted/xcloak-setup" restore "$PWD" > "$scratch/error" 2>&1; then
  echo 'Failed database restore reported success' >&2
  exit 1
fi
grep -Fq 'Database restore failed' "$scratch/error"
grep -Fqx 'XCLOAK_REPORT_DELIVERY_ENABLED=false' "$XCLOAK_STATE_DIR/settings.env"
[[ "$(grep -c '^XCLOAK_REPORT_DELIVERY_ENABLED=' "$XCLOAK_STATE_DIR/settings.env")" == 1 ]]
if "$root/deploy/self-hosted/xcloak-setup" start > "$scratch/error" 2>&1; then
  echo 'An incomplete restore was allowed to start' >&2
  exit 1
fi
grep -Fq 'Restore did not finish' "$scratch/error"
"$root/deploy/self-hosted/xcloak-setup" logs

mkdir "$scratch/agent-assets" "$scratch/systemd" "$scratch/agent-state"
case "$(uname -m)" in
  x86_64) asset=xcloak-agent-linux-amd64 ;;
  aarch64) asset=xcloak-agent-linux-arm64 ;;
  *) printf '%s\n' 'Agent installer fixture requires x86-64 or ARM64.' >&2; exit 1 ;;
esac
printf '#!/bin/sh\nexit 0\n' > "$scratch/agent-assets/$asset"
openssl genpkey -algorithm ED25519 -out "$scratch/test-key.pem"
key=$(openssl pkey -in "$scratch/test-key.pem" -pubout -outform DER | tail -c 32 | base64 -w0 | tr '+/' '-_' | tr -d '=')
image=$(printf 'sha256:%064d' 1)
bash "$root/scripts/package-self-hosted.sh" v0.0.1-fixture example/project "$key" \
  "$image" "$image" "$image" "$image" "$image" "$scratch/bundle" >/dev/null
mkdir "$scratch/bundle/unpacked"
tar -xzf "$scratch/bundle/xcloak-selfhost-v0.0.1-fixture.tar.gz" -C "$scratch/bundle/unpacked"
bundle_docs="$scratch/bundle/unpacked/xcloak-selfhost-v0.0.1-fixture"
grep -Fq 'agent-deployment.md#what-the-agent-collects' "$bundle_docs/README.md"
grep -Fq 'README.md#enroll-endpoints' "$bundle_docs/agent-deployment.md"
grep -Fq 'example/project/blob/v0.0.1-fixture/docs/deployment-guide.md#splunk-audit-forwarding' "$bundle_docs/README.md"
grep -Fq 'example/project/blob/v0.0.1-fixture/docs/user-guide.md#scheduled-reports' "$bundle_docs/README.md"
# Exercise the release bundle's control flow with the existing Docker fixture.
printf '#!/bin/sh\nexit 0\n' > "$scratch/bin/curl"
printf '#!/bin/sh\nexit 0\n' > "$scratch/bin/ss"
chmod +x "$scratch/bin/"{curl,ss}
export XCLOAK_STATE_DIR="$scratch/bundle-installed"
"$bundle_docs/xcloak-setup" install --host localhost --tls internal --bind 127.0.0.1 \
  --http-port 18088 --https-port 18443 --project xcloak-pilot-fixture >/dev/null
cp -- "$XCLOAK_STATE_DIR/settings.env" "$scratch/original-bundle-settings"
bundle_code=$("$bundle_docs/xcloak-setup" setup-code)
[[ "$bundle_code" =~ ^[a-f0-9]{48}$ ]]

next_image=$(printf 'sha256:%064d' 2)
bash "$root/scripts/package-self-hosted.sh" v0.0.2-fixture example/project "$key" \
  "$next_image" "$next_image" "$image" "$image" "$image" "$scratch/bundle" >/dev/null
tar -xzf "$scratch/bundle/xcloak-selfhost-v0.0.2-fixture.tar.gz" -C "$scratch/bundle/unpacked"
next_bundle="$scratch/bundle/unpacked/xcloak-selfhost-v0.0.2-fixture"
"$next_bundle/xcloak-setup" upgrade >/dev/null
grep -Fqx 'XCLOAK_RELEASE_VERSION=v0.0.2-fixture' "$XCLOAK_STATE_DIR/current/release.env"
cmp "$scratch/original-bundle-settings" "$XCLOAK_STATE_DIR/settings.env"
[[ "$("$next_bundle/xcloak-setup" setup-code)" == "$bundle_code" ]]
backups=("$XCLOAK_STATE_DIR/backups/"*/)
[[ "${#backups[@]}" == 1 ]]
snapshot=${backups[0]}
(cd -- "$snapshot" && sha256sum --check --status SHA256SUMS)
grep -Fqx 'XCLOAK_RELEASE_VERSION=v0.0.1-fixture' "$snapshot/release.env"

export XCLOAK_STATE_DIR="$scratch/bundle-restored"
"$bundle_docs/xcloak-setup" restore "$snapshot" --project xcloak-restore-fixture >/dev/null
[[ ! -e "$XCLOAK_STATE_DIR/.restore-in-progress" ]]
grep -Fqx 'XCLOAK_PROJECT=xcloak-restore-fixture' "$XCLOAK_STATE_DIR/settings.env"
grep -Fqx 'XCLOAK_REPORT_DELIVERY_ENABLED=false' "$XCLOAK_STATE_DIR/settings.env"
grep -Fqx 'XCLOAK_RELEASE_VERSION=v0.0.1-fixture' "$XCLOAK_STATE_DIR/current/release.env"
[[ "$("$bundle_docs/xcloak-setup" setup-code)" == "$bundle_code" ]]

openssl dgst -sha256 -binary "$scratch/agent-assets/$asset" > "$scratch/test-digest"
openssl pkeyutl -sign -rawin -inkey "$scratch/test-key.pem" -in "$scratch/test-digest" |
  base64 -w0 | tr '+/' '-_' | tr -d '=' > "$scratch/agent-assets/$asset.sig"
sed -e "s|@SIGNING_PUBLIC_KEY@|$key|g" \
    -e "s|/etc/xcloak-agent|$scratch/agent-config|g" \
    -e "s|/etc/systemd/system|$scratch/systemd|g" \
    -e "s|/run/systemd/system|$scratch/systemd|g" \
    -e "s|/usr/local/bin/xcloak-agent|$scratch/agent-binary|g" \
    -e "s|state_dir=/var/lib/xcloak-agent|state_dir=$scratch/agent-state|g" \
    "$bundle_docs/xcloak-agent-install" > "$scratch/agent-install"
mkdir -p "$scratch/agent-state/xcloak-agent-desktop"
printf 'synthetic-enrolled-token\n' > "$scratch/agent-state/xcloak-agent-desktop/token"
printf '#!/bin/sh\nprintf "0\\n"\n' > "$scratch/bin/id"
printf '#!/bin/sh\n[ "$1" != cat ]\n' > "$scratch/bin/systemctl"
printf '#!/bin/sh\nexit 0\n' > "$scratch/bin/curl"
printf '#!/bin/sh\nexit 0\n' > "$scratch/bin/journalctl"
printf '#!/bin/sh\n[ "$*" = "group systemd-journal" ] || [ "$*" = "passwd xcloak-agent" ]\n' > "$scratch/bin/getent"
chmod +x "$scratch/bin/"{id,systemctl,curl,journalctl,getent}
agent_env="$scratch/agent-config/agent.env"
agent_unit="$scratch/systemd/xcloak-agent.service"
bash "$scratch/agent-install" --server https://qa.example.test --assets "$scratch/agent-assets" >/dev/null
grep -Fqx 'XCLOAK_AUTH_LOG_SOURCE=auto' "$agent_env"
grep -Fqx 'User=xcloak-agent' "$agent_unit"
grep -Fqx 'Group=xcloak-agent' "$agent_unit"
if grep -Fq 'DynamicUser=' "$agent_unit"; then
  printf '%s\n' 'DynamicUser should not be set (breaks systemd D-Bus queries on dbus-daemon).' >&2
  exit 1
fi
if grep -Fq 'SupplementaryGroups=' "$agent_unit"; then
  printf '%s\n' 'The default installer granted journal access.' >&2
  exit 1
fi
bash "$scratch/agent-install" --auth-log-source journal --assets "$scratch/agent-assets" >/dev/null
grep -Fqx 'XCLOAK_AUTH_LOG_SOURCE=journal' "$agent_env"
grep -Fqx 'SupplementaryGroups=systemd-journal' "$agent_unit"
bash "$scratch/agent-install" --assets "$scratch/agent-assets" >/dev/null
grep -Fqx 'XCLOAK_AUTH_LOG_SOURCE=journal' "$agent_env"
grep -Fqx 'SupplementaryGroups=systemd-journal' "$agent_unit"
bash "$scratch/agent-install" --auth-log-source file --assets "$scratch/agent-assets" >/dev/null
grep -Fqx 'XCLOAK_AUTH_LOG_SOURCE=file' "$agent_env"
if grep -Fq 'SupplementaryGroups=' "$agent_unit"; then
  printf '%s\n' 'Switching to files left journal access enabled.' >&2
  exit 1
fi
if bash "$scratch/agent-install" --auth-log-source invalid --assets "$scratch/agent-assets" >"$scratch/error" 2>&1; then
  printf '%s\n' 'The installer accepted an invalid authentication log source.' >&2
  exit 1
fi
grep -Fq 'Authentication log source must be auto, file, or journal' "$scratch/error"
grep -Fqx 'XCLOAK_AUTH_LOG_SOURCE=file' "$agent_env"
bash "$scratch/agent-install" --auth-log-source auto --assets "$scratch/agent-assets" >/dev/null
grep -Fqx 'XCLOAK_AUTH_LOG_SOURCE=auto' "$agent_env"

# Verify xcloak-setup auto-update enable / status / disable without touching host systemd.
mkdir -m 700 "$scratch/autoupdate-state" "$scratch/autoupdate-systemd"
printf 'XCLOAK_PROJECT=au-test\nXCLOAK_URL=https://localhost:8443\n' > "$scratch/autoupdate-state/settings.env"
XCLOAK_STATE_DIR="$scratch/autoupdate-state" XCLOAK_SYSTEMD_DIR="$scratch/autoupdate-systemd" \
  "$root/deploy/self-hosted/xcloak-setup" auto-update enable >/dev/null
[[ -f "$scratch/autoupdate-systemd/xcloak-auto-update.service" ]]
[[ -f "$scratch/autoupdate-systemd/xcloak-auto-update.timer" ]]
grep -Fq 'upgrade --if-available' "$scratch/autoupdate-systemd/xcloak-auto-update.service"
XCLOAK_STATE_DIR="$scratch/autoupdate-state" XCLOAK_SYSTEMD_DIR="$scratch/autoupdate-systemd" \
  "$root/deploy/self-hosted/xcloak-setup" auto-update status | grep -Fq 'enabled'
XCLOAK_STATE_DIR="$scratch/autoupdate-state" XCLOAK_SYSTEMD_DIR="$scratch/autoupdate-systemd" \
  "$root/deploy/self-hosted/xcloak-setup" auto-update disable >/dev/null
[[ ! -e "$scratch/autoupdate-systemd/xcloak-auto-update.timer" ]]
XCLOAK_STATE_DIR="$scratch/autoupdate-state" XCLOAK_SYSTEMD_DIR="$scratch/autoupdate-systemd" \
  "$root/deploy/self-hosted/xcloak-setup" auto-update status | grep -Fq 'disabled'

# Production installer source must stay aligned with the website installer.
grep -Fq 'umask 077' "$root/scripts/get-xcloak.sh"
grep -Fq 'RELEASE_SIGNING_PUBKEY_PEM=' "$root/scripts/get-xcloak.sh"
grep -Fq 'verify_ed25519' "$root/scripts/get-xcloak.sh"
grep -Fq -- "--proto '=https'" "$root/scripts/get-xcloak.sh"
default_version=$(tr -d '[:space:]' < "$root/scripts/DEFAULT_INSTALL_VERSION")
grep -Fq "DEFAULT_VERSION=\"${default_version}\"" "$root/scripts/get-xcloak.sh"
grep -Fq 'Local source-build' "$root/install.sh"
bash -n "$root/scripts/get-xcloak.sh"
bash -n "$root/install.sh"

printf 'Installer regression checks passed.\n'
