SELECT
    COUNT(*) FILTER (WHERE state = 'active' AND pid <> pg_backend_pid()),
    COUNT(*) FILTER (WHERE state = 'active' AND pid <> pg_backend_pid() AND cardinality(pg_blocking_pids(pid)) > 0),
    COALESCE(MAX(EXTRACT(EPOCH FROM (now() - query_start))) FILTER (WHERE state = 'active' AND pid <> pg_backend_pid() AND cardinality(pg_blocking_pids(pid)) > 0), 0),
    COUNT(*) FILTER (WHERE state = 'active' AND pid <> pg_backend_pid() AND application_name = 'db-vitals'),
    COUNT(*) FILTER (WHERE backend_type = 'client backend'),
    COUNT(*) FILTER (WHERE backend_type = 'client backend' AND application_name = 'db-vitals')
FROM pg_stat_activity;
