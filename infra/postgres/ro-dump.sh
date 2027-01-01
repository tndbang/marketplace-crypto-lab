#!/bin/sh
set -eu

: "${RO_DUMP_PASSWORD:?RO_DUMP_PASSWORD must be set}"

psql -v ON_ERROR_STOP=1 \
     -v ro_pass="${RO_DUMP_PASSWORD}" \
     --username "$POSTGRES_USER" \
     --dbname "$POSTGRES_DB" <<'EOSQL'
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ro_dump') THEN
        CREATE ROLE ro_dump LOGIN;
    END IF;
END
$$;

ALTER ROLE ro_dump WITH LOGIN PASSWORD :'ro_pass';

REVOKE ALL ON SCHEMA public FROM ro_dump;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ro_dump;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM ro_dump;

GRANT USAGE ON SCHEMA public TO ro_dump;
GRANT SELECT ON TABLE orders TO ro_dump;
EOSQL
