#!/bin/sh
set -eu
# This is only run when the database volume is FIRST initialized.
psql -X -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv pass KS_RUNTIME_PASSWORD
CREATE ROLE ks_runtime LOGIN PASSWORD :'pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE kubeshield TO ks_runtime;
SQL
