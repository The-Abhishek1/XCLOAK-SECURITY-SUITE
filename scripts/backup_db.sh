#!/usr/bin/env bash
# Dumps the XCLOAK Postgres database to backups/, then deletes dumps older
# than RETENTION_DAYS. Reads DB_* from xcloak-platform/backend/.env so this stays
# in sync with whatever the backend is actually connecting to.
#
# Usage: ./scripts/backup_db.sh
# Cron (daily at 02:00): 0 2 * * * /path/to/xcloak/scripts/backup_db.sh >> /var/log/xcloak-backup.log 2>&1

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -n "${XCLOAK_DB_ENV_FILE:-}" ]]; then
  ENV_FILE="$XCLOAK_DB_ENV_FILE"
elif [[ -f "$REPO_ROOT/.env" ]]; then
  ENV_FILE="$REPO_ROOT/.env"
elif [[ -f "$REPO_ROOT/xcloak-platform/backend/.env" ]]; then
  ENV_FILE="$REPO_ROOT/xcloak-platform/backend/.env"
else
  ENV_FILE="$REPO_ROOT/.env.quickstart"
fi
BACKUP_DIR="${XCLOAK_BACKUP_DIR:-$REPO_ROOT/backups}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
DB_CONTAINER="${XCLOAK_DB_CONTAINER:-}"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "missing $ENV_FILE — can't read DB credentials" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

db_tool() {
  if [[ -n "$DB_CONTAINER" ]]; then
    docker exec -i --env PGPASSWORD "$DB_CONTAINER" "$@"
  else
    "$@"
  fi
}

umask 077
mkdir -p "$BACKUP_DIR"

timestamp="$(date +%Y%m%d_%H%M%S)"
temp_dump=$(mktemp "$BACKUP_DIR/.ngfw_${timestamp}.XXXXXX")
trap 'rm -f "$temp_dump"' EXIT
dest="$BACKUP_DIR/ngfw_${timestamp}_${temp_dump##*.}.dump"

PGPASSWORD="$DB_PASSWORD" db_tool pg_dump \
  -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" \
  --format=custom --no-owner > "$temp_dump"
db_tool pg_restore --list < "$temp_dump" > /dev/null
mv "$temp_dump" "$dest"

echo "backup written: $dest ($(du -h "$dest" | cut -f1))"

find "$BACKUP_DIR" -maxdepth 1 -type f \( -name 'ngfw_*.dump' -o -name 'ngfw_*.sql.gz' \) \
  -mtime "+${RETENTION_DAYS}" -delete

echo "pruned backups older than ${RETENTION_DAYS} days"
