#!/usr/bin/env sh
set -eu
# Keep the role referenced by archive grants available on fresh and recovered servers.
psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<'SQL'
CREATE ROLE xcloak_app NOLOGIN;
SQL
