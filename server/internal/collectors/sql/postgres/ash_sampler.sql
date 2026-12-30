SELECT
    pid,
    COALESCE((pg_blocking_pids(pid))[1], 0),
    COALESCE(wait_event_type, 'CPU'),
    COALESCE(wait_event, 'CPU'),
    COALESCE(datname, ''),
    COALESCE(usename, ''),
    COALESCE(application_name, ''),
    COALESCE(client_addr::text, ''),
    COALESCE(EXTRACT(EPOCH FROM (now() - query_start)) * 1000, 0)::bigint,
    COALESCE(query, '')
FROM pg_stat_activity
WHERE state = 'active' AND pid <> pg_backend_pid();
