#!/usr/bin/env bash
set -eu

psql --set ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv app_password FORENSICS_DB_PASSWORD
CREATE ROLE forensic_app LOGIN PASSWORD :'app_password';
ALTER DATABASE forensic_workbench OWNER TO forensic_app;
SQL
