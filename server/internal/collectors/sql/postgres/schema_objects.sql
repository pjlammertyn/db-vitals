SELECT
    current_database(),
    obj.schema_name,
    obj.obj_type,
    obj.obj_name,
    obj.fingerprint
FROM (
    SELECT
        n.nspname AS schema_name,
        CASE c.relkind WHEN 'r' THEN 'U' WHEN 'p' THEN 'U' WHEN 'v' THEN 'V' WHEN 'm' THEN 'MV' ELSE c.relkind::text END AS obj_type,
        c.relname AS obj_name,
        (
            SELECT COUNT(*)::text || ':' || COALESCE(md5(string_agg(a.attname || ':' || format_type(a.atttypid, a.atttypmod), ',' ORDER BY a.attnum)), '')
            FROM pg_attribute a
            WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
        ) AS fingerprint
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
      AND n.nspname NOT LIKE 'pg_toast%'
      AND c.relkind IN ('r', 'p', 'v', 'm')
    UNION ALL
    SELECT
        n.nspname AS schema_name,
        CASE p.prokind WHEN 'p' THEN 'P' ELSE 'FN' END AS obj_type,
        p.proname AS obj_name,
        md5(pg_get_function_identity_arguments(p.oid)) AS fingerprint
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
      AND n.nspname NOT LIKE 'pg_toast%'
    UNION ALL
    SELECT
        n.nspname AS schema_name,
        'TR' AS obj_type,
        c.relname || '.' || tg.tgname AS obj_name,
        tg.tgtype::text || ':' || tg.tgenabled::text AS fingerprint
    FROM pg_trigger tg
    JOIN pg_class c ON c.oid = tg.tgrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE NOT tg.tgisinternal
      AND n.nspname NOT IN ('pg_catalog', 'information_schema')
) obj
ORDER BY obj.schema_name, obj.obj_type, obj.obj_name
LIMIT 500;
