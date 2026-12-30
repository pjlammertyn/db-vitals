SELECT
    COUNT(*) FILTER (WHERE backend_type = 'client backend')::bigint AS total_conns,
    COUNT(*) FILTER (WHERE backend_type = 'client backend' AND state = 'active' AND pid <> pg_backend_pid())::bigint AS active_conns,
    COUNT(*) FILTER (WHERE backend_type = 'client backend' AND state = 'idle in transaction')::bigint AS idle_in_tx_count,
    COALESCE(MAX(EXTRACT(EPOCH FROM (now() - xact_start))) FILTER (WHERE backend_type = 'client backend' AND state = 'idle in transaction'), 0)::bigint AS idle_in_tx_max_sec,
    COUNT(*) FILTER (WHERE backend_type = 'client backend' AND state = 'active' AND pid <> pg_backend_pid() AND EXTRACT(EPOCH FROM (now() - query_start)) > 300)::bigint AS long_running_queries,
    COUNT(*) FILTER (WHERE backend_type = 'client backend' AND (application_name ILIKE '%pgadmin%' OR application_name ILIKE '%dbeaver%'))::bigint AS interactive_gui_clients,
    COUNT(*) FILTER (
        WHERE a.backend_type = 'client backend'
          AND a.client_addr IS NOT NULL
          AND a.client_addr <> '127.0.0.1'::inet
          AND a.client_addr <> '::1'::inet
          AND COALESCE(s.ssl, false) = false
    )::bigint AS unencrypted_remote_clients,
    COUNT(*) FILTER (WHERE backend_type = 'autovacuum worker')::bigint AS autovacuum_workers_active,
    COALESCE(MAX(EXTRACT(EPOCH FROM (now() - query_start))) FILTER (WHERE backend_type = 'autovacuum worker'), 0)::bigint AS autovacuum_max_age_sec,
    COUNT(*) FILTER (WHERE backend_type = 'autovacuum worker' AND query ILIKE '%to prevent wraparound%')::bigint AS autovacuum_wraparound_active
FROM pg_stat_activity a
LEFT JOIN pg_stat_ssl s ON s.pid = a.pid;
