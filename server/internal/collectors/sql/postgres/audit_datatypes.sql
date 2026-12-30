SELECT
    COUNT(*) FILTER (WHERE t.typname = 'json')::bigint AS json_cols,
    COUNT(*) FILTER (WHERE t.typname = 'varchar')::bigint AS varchar_cols,
    COUNT(*) FILTER (WHERE t.typname IN ('float4', 'float8'))::bigint AS float_cols,
    COUNT(*) FILTER (WHERE t.typtype = 'e')::bigint AS enum_cols,
    COUNT(*) FILTER (WHERE t.typname = 'oid')::bigint AS oid_cols,
    (SELECT COUNT(*)::bigint FROM pg_largeobject_metadata) AS large_objects,
    (SELECT COUNT(*)::bigint FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relpersistence = 'u' AND c.relkind = 'r'
       AND n.nspname NOT IN ('pg_catalog', 'information_schema')) AS unlogged_tables
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_type t ON t.oid = a.atttypid
WHERE a.attnum > 0
  AND NOT a.attisdropped
  AND c.relkind IN ('r', 'p')
  AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast');
