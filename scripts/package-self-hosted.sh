#!/usr/bin/env bash
# Package the files consumed by a customer installing a tagged release.
set -euo pipefail
umask 022

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if [[ $# -ne 9 ]]; then
  echo "Usage: $0 VERSION OWNER/REPO PUBLIC_KEY BACKEND FRONTEND POSTGRES REDIS CADDY OUTPUT_DIRECTORY" >&2
  exit 2
fi
version=$1 repository=$2 key=$3 backend=$4 frontend=$5 postgres=$6 redis=$7 caddy=$8 output=$9
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9a-zA-Z.-]+)?$ &&
   "$repository" =~ ^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$ &&
   "$key" =~ ^[a-zA-Z0-9_-]{43}$ ]] || { echo "Invalid version, repository, or signing key." >&2; exit 2; }
for image in "$backend" "$frontend" "$postgres" "$redis" "$caddy"; do
  [[ "$image" =~ ^[a-zA-Z0-9./:_-]+@sha256:[0-9a-f]{64}$ || "$image" =~ ^sha256:[0-9a-f]{64}$ ]] ||
    { echo "Every bundled image must have an immutable SHA-256 reference." >&2; exit 2; }
done

mkdir -p -- "$output"
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
name="xcloak-selfhost-$version"
package="$temp/$name"
mkdir "$package"
install -m 644 -- "$root/deploy/self-hosted/"{compose.yaml,Caddyfile} "$root/LICENSE-COMMUNITY.md" "$package/"
install -m 755 -- "$root/deploy/self-hosted/"{xcloak-setup,init-role.sh} "$package/"
docs_url="https://github.com/$repository/blob/$version/docs"
sed -e "s|(deployment-guide.md#|($docs_url/deployment-guide.md#|g" \
    -e "s|(user-guide.md#|($docs_url/user-guide.md#|g" \
    "$root/docs/self-hosted.md" > "$package/README.md"
sed -e "s|(self-hosted.md#|(README.md#|g" -e "s|(user-guide.md#|($docs_url/user-guide.md#|g" \
    "$root/docs/agent-deployment.md" > "$package/agent-deployment.md"
cat > "$package/release.env" <<RELEASE
XCLOAK_RELEASE_VERSION=$version
XCLOAK_RELEASE_URL=https://github.com/$repository/releases/tag/$version
XCLOAK_BACKEND_IMAGE=$backend
XCLOAK_FRONTEND_IMAGE=$frontend
XCLOAK_POSTGRES_IMAGE=$postgres
XCLOAK_REDIS_IMAGE=$redis
XCLOAK_CADDY_IMAGE=$caddy
RELEASE
sed -e "s|@RELEASE_DOWNLOAD@|https://github.com/$repository/releases/download/$version|g" \
    -e "s|@SIGNING_PUBLIC_KEY@|$key|g" "$root/deploy/self-hosted/xcloak-agent-install.in" > "$package/xcloak-agent-install"
chmod 755 "$package/xcloak-agent-install"
install -m 755 "$package/xcloak-agent-install" "$output/"
sed -e "s|@RELEASE_DOWNLOAD@|https://github.com/$repository/releases/download/$version|g" \
    -e "s|@SIGNING_PUBLIC_KEY@|$key|g" "$root/deploy/self-hosted/xcloak-agent-install-macos.in" > "$package/xcloak-agent-install-macos.sh"
chmod 755 "$package/xcloak-agent-install-macos.sh"
install -m 755 "$package/xcloak-agent-install-macos.sh" "$output/"
install -m 644 "$root/deploy/self-hosted/xcloak-agent-install.ps1" "$package/xcloak-agent-install.ps1"
install -m 644 "$root/deploy/self-hosted/xcloak-agent-install.ps1" "$output/"
tar -C "$temp" -czf "$output/$name.tar.gz" "$name"
(cd "$output" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
printf 'Packaged %s/%s.tar.gz\n' "$output" "$name"
