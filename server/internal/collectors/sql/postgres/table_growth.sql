SELECT
    current_database(),
    schemaname,
    relname,
    COALESCE(n_live_tup, 0)::bigint,
    (pg_total_relation_size(relid) / 1048576.0)::float8,
    (pg_relation_size(relid) / 1048576.0)::float8,
    (pg_indexes_size(relid) / 1048576.0)::float8,
    GREATEST(0, (pg_total_relation_size(relid) - pg_relation_size(relid) - pg_indexes_size(relid)) / 1048576.0)::float8
FROM pg_stat_user_tables
ORDER BY pg_total_relation_size(relid) DESC
LIMIT 100;
