SELECT
    n.nspname || '.' || c.relname AS object_name,
    c.relkind::text AS relkind,
    COUNT(*)::bigint AS buffered_pages,
    (COUNT(*)::double precision * 8192.0) / (1024.0 * 1024.0) AS buffered_mb,
    ROUND(100.0 * COUNT(*) / NULLIF((SELECT setting::double precision FROM pg_settings WHERE name = 'shared_buffers'), 0), 2)::double precision AS pct_of_cache
FROM pg_buffercache b
INNER JOIN pg_class c ON b.relid = c.oid
INNER JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
GROUP BY n.nspname, c.relname, c.relkind
ORDER BY buffered_pages DESC
LIMIT 15;
