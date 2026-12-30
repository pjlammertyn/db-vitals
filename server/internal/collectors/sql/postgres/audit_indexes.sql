SELECT
    (SELECT COUNT(*)::bigint
     FROM pg_constraint con
     JOIN pg_class rel ON rel.oid = con.conrelid
     JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace
     WHERE con.contype = 'f'
       AND nsp.nspname NOT IN ('pg_catalog', 'information_schema')
       AND NOT EXISTS (
           SELECT 1 FROM pg_index i
           WHERE i.indrelid = con.conrelid
             AND i.indkey::int2[] @> con.conkey
       )) AS unindexed_fks,
    (SELECT COUNT(*)::bigint FROM (
        SELECT indrelid, indkey
        FROM pg_index i
        JOIN pg_class c ON c.oid = i.indrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
        GROUP BY indrelid, indkey
        HAVING COUNT(*) > 1
    ) d) AS duplicate_indexes,
    (SELECT COUNT(*)::bigint FROM pg_index WHERE NOT indisvalid) AS invalid_indexes,
    (SELECT COUNT(*)::bigint
     FROM pg_class c
     JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind = 'r'
       AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
       AND NOT EXISTS (
           SELECT 1 FROM pg_constraint con
           WHERE con.conrelid = c.oid AND con.contype = 'p'
       )) AS missing_pks,
    (SELECT COUNT(*)::bigint FROM (
        SELECT indrelid
        FROM pg_index i
        JOIN pg_class c ON c.oid = i.indrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
        GROUP BY indrelid
        HAVING COUNT(*) >= 10
    ) e) AS tables_excess_indexes,
    COALESCE((
        SELECT CASE WHEN SUM(pg_table_size(c.oid)) > 0
            THEN SUM(pg_indexes_size(c.oid))::double precision / SUM(pg_table_size(c.oid))::double precision
            ELSE 0 END
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind = 'r'
          AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
    ), 0)::double precision AS total_index_to_table_ratio,
    COALESCE((
        SELECT MAX(pg_indexes_size(c.oid)::double precision / NULLIF(pg_table_size(c.oid), 0)::double precision)
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind = 'r'
          AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
          AND pg_table_size(c.oid) >= 104857600
    ), 0)::double precision AS max_index_to_table_ratio;
