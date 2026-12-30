SELECT
    current_database() AS db_name,
    relid::int AS file_id,
    'PG_TABLE' AS file_type,
    schemaname || '.' || relname AS object_name,
    COALESCE(heap_blks_read + toast_blks_read, 0)::bigint AS reads_total,
    COALESCE(heap_blks_hit + toast_blks_hit, 0)::bigint AS hits_total,
    pg_relation_size(relid)::double precision / (1024.0 * 1024.0) AS size_mb
FROM pg_statio_user_tables
UNION ALL
SELECT
    current_database() AS db_name,
    indexrelid::int AS file_id,
    'PG_INDEX' AS file_type,
    schemaname || '.' || indexrelname AS object_name,
    COALESCE(idx_blks_read, 0)::bigint AS reads_total,
    COALESCE(idx_blks_hit, 0)::bigint AS hits_total,
    pg_relation_size(indexrelid)::double precision / (1024.0 * 1024.0) AS size_mb
FROM pg_statio_user_indexes
ORDER BY reads_total DESC
LIMIT 50;
