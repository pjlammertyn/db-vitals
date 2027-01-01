SELECT
    current_database(),
    schemaname,
    relname,
    indexrelname,
    COALESCE(idx_scan, 0)::bigint,
    COALESCE(idx_tup_read, 0)::bigint,
    COALESCE(idx_tup_fetch, 0)::bigint,
    (pg_relation_size(indexrelid) / 1048576.0)::float8
FROM pg_stat_user_indexes
ORDER BY COALESCE(idx_scan, 0) DESC, pg_relation_size(indexrelid) DESC
LIMIT 150;
