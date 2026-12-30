-- SPDX-License-Identifier: MPL-2.0
-- Least-privilege roles for local PostgreSQL testing (docs/collectors.md).
--   dbvitals_ro  : read-only monitoring role (pg_monitor only)
--   dbvitals_sim : load-simulator role scoped strictly to dbvitals_test (no SUPERUSER)

CREATE EXTENSION IF NOT EXISTS pg_stat_statements;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dbvitals_ro') THEN
        CREATE ROLE dbvitals_ro LOGIN PASSWORD 'dev_only_ro_pass';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dbvitals_sim') THEN
        CREATE ROLE dbvitals_sim LOGIN PASSWORD 'dev_only_sim_pass';
    END IF;
END
$$;

GRANT pg_monitor TO dbvitals_ro;
GRANT CONNECT ON DATABASE dbvitals_test TO dbvitals_ro;

GRANT CONNECT, TEMPORARY ON DATABASE dbvitals_test TO dbvitals_sim;
GRANT USAGE, CREATE ON SCHEMA public TO dbvitals_sim;
