#!/bin/bash
# Called by Patroni once after the cluster is first initialized on the primary.
# $1 = libpq connection string to the primary (passed by Patroni).
# Creates the application database if it doesn't already exist.
set -euo pipefail

DB="${POSTGRES_DB:-ngfw}"
USER="${PATRONI_SUPERUSER_USERNAME:-xcloak}"

[[ "$DB" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || { echo "[post_init] invalid POSTGRES_DB identifier" >&2; exit 1; }
[[ "$USER" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || { echo "[post_init] invalid PATRONI_SUPERUSER_USERNAME identifier" >&2; exit 1; }

psql "$1" -X -v db="$DB" <<'SQL' 2>/dev/null || true
CREATE DATABASE :"db";
SQL

psql "$1" -X -v ON_ERROR_STOP=1 -v db="$DB" -v user="$USER" <<'SQL'
GRANT ALL PRIVILEGES ON DATABASE :"db" TO :"user";
SQL

echo "[post_init] database '$DB' ready"
