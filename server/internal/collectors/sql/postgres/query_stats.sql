SELECT
    COALESCE(d.datname, ''),
    s.query,
    s.calls,
    s.total_exec_time,
    s.shared_blks_hit,
    s.shared_blks_read,
    s.shared_blks_written,
    s.temp_blks_written
FROM pg_stat_statements s
LEFT JOIN pg_database d ON d.oid = s.dbid
ORDER BY s.total_exec_time DESC
LIMIT 50;
