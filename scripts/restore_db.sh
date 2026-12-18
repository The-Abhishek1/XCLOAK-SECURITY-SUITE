#!/usr/bin/env bash
# Restore a custom archive to a separate, empty database. Older PostgreSQL
# .sql.gz backups keep their original in-place restore behavior.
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
DB_CONTAINER="${XCLOAK_DB_CONTAINER:-}"

if [[ $# -ne 1 || ! -f "$1" ]]; then
  echo "usage: $0 <backup.dump|backup.sql.gz>" >&2
  exit 1
fi
backup_file="$1"
if [[ ! -f "$ENV_FILE" ]]; then
  echo "missing $ENV_FILE — can't read DB credentials" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a
export PGPASSWORD="$DB_PASSWORD"

db_tool() {
  if [[ -n "$DB_CONTAINER" ]]; then
    docker exec -i --env PGPASSWORD "$DB_CONTAINER" "$@"
  else
    "$@"
  fi
}

connection=(-h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME")
sql() {
  db_tool psql "${connection[@]}" -X --no-align --tuples-only -v ON_ERROR_STOP=1 "$@"
}

archive=false
timescale=false
case "$backup_file" in
  *.dump)
    archive=true
    if db_tool pg_restore --list < "$backup_file" |
        awk '/[[:space:]]EXTENSION[[:space:]]+-[[:space:]]+timescaledb([[:space:]]|$)/ { found=1 } END { exit !found }'
    then
      timescale=true
    fi
    db_tool pg_restore --list < "$backup_file" >/dev/null
    occupied=$(sql -c "
      SELECT EXISTS (
        SELECT 1
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r','p','m')
          AND NOT EXISTS (
            SELECT 1 FROM pg_depend d
            WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e'
          )
      )" < /dev/null)
    if [[ "$occupied" != f ]]; then
      echo "Target contains application tables. Use a separate, empty database for this archive." >&2
      exit 1
    fi
    ;;
  *.sql.gz)
    gzip -t -- "$backup_file"
    if gzip -cd -- "$backup_file" |
        awk '/^CREATE EXTENSION .*timescaledb([[:space:];]|$)/ { found=1 } END { exit !found }'
    then
      echo "This is a legacy TimescaleDB SQL dump. Use a custom archive or recover the legacy dump in a separate instance using the TimescaleDB restore procedure." >&2
      exit 1
    fi
    ;;
  *)
    echo "unsupported backup format" >&2
    exit 1
    ;;
esac

echo "About to restore '$backup_file' into '$DB_NAME' on $DB_HOST:$DB_PORT."
if [[ "$archive" == false ]]; then
  echo "This legacy restore drops objects in the target database."
fi
echo "Type the database name to confirm:"
read -r confirm
if [[ "$confirm" != "$DB_NAME" ]]; then
  echo "confirmation did not match — aborting" >&2
  exit 1
fi

if [[ "$archive" == true ]]; then
  if [[ "$timescale" == true ]]; then
    sql -c 'CREATE EXTENSION IF NOT EXISTS timescaledb' >/dev/null
    sql -c 'SELECT timescaledb_pre_restore()' >/dev/null
    trap 'sql -c "SELECT timescaledb_post_restore()" >/dev/null' EXIT
  fi
  db_tool pg_restore "${connection[@]}" --exit-on-error --single-transaction --no-owner < "$backup_file"
  if [[ "$timescale" == true ]]; then
    sql -c 'SELECT timescaledb_post_restore()' >/dev/null
    trap - EXIT
  fi
else
  gzip -cd -- "$backup_file" | sql --single-transaction
fi

echo "restore complete"
