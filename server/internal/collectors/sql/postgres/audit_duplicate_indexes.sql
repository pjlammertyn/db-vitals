SELECT
    n.nspname || '.' || t.relname AS table_name,
    string_agg(ci.relname, ', ' ORDER BY ci.relname) AS duplicate_indexes,
    COUNT(*)::bigint AS dup_count,
    SUM(pg_relation_size(i.indexrelid))::double precision / (1024 * 1024) AS total_size_mb
FROM pg_index i
JOIN pg_class t ON t.oid = i.indrelid
JOIN pg_class ci ON ci.oid = i.indexrelid
JOIN pg_namespace n ON n.oid = t.relnamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
GROUP BY n.nspname, t.relname, i.indrelid, i.indkey
HAVING COUNT(*) > 1
ORDER BY total_size_mb DESC
LIMIT 25;
