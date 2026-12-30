SELECT
    COUNT(*),
    COUNT(*) FILTER (WHERE cardinality(pg_blocking_pids(pid)) > 0),
    COALESCE(MAX(EXTRACT(EPOCH FROM (now() - query_start))) FILTER (WHERE cardinality(pg_blocking_pids(pid)) > 0), 0)
FROM pg_stat_activity
WHERE state = 'active' AND pid <> pg_backend_pid();
