SELECT
    current_database(),
    schemaname || '.' || relname,
    'heap',
    CASE WHEN (n_live_tup + n_dead_tup) > 0 THEN 100.0 * n_dead_tup / (n_live_tup + n_dead_tup) ELSE 0 END,
    n_dead_tup
FROM pg_stat_user_tables
WHERE n_dead_tup > 1000
ORDER BY n_dead_tup DESC
LIMIT 25;
