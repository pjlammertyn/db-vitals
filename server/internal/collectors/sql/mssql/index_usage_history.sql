SELECT TOP 150
    ISNULL(DB_NAME(), ''),
    ISNULL(sc.name, ''),
    ISNULL(o.name, ''),
    ISNULL(i.name, ''),
    ISNULL(us.user_seeks, 0),
    ISNULL(us.user_scans, 0),
    ISNULL(us.user_lookups, 0),
    ISNULL(us.user_updates, 0),
    CAST(ISNULL(ps.reserved_page_count, 0) * 8.0 / 1024.0 AS float)
FROM sys.indexes i
JOIN sys.objects o ON i.object_id = o.object_id
JOIN sys.schemas sc ON o.schema_id = sc.schema_id
LEFT JOIN sys.dm_db_index_usage_stats us
    ON us.database_id = DB_ID()
   AND us.object_id = i.object_id
   AND us.index_id = i.index_id
OUTER APPLY (
    SELECT SUM(p.reserved_page_count) AS reserved_page_count
    FROM sys.dm_db_partition_stats p
    WHERE p.object_id = i.object_id AND p.index_id = i.index_id
) ps
WHERE o.is_ms_shipped = 0
  AND i.index_id > 0
  AND i.name IS NOT NULL
ORDER BY (ISNULL(us.user_seeks, 0) + ISNULL(us.user_scans, 0) + ISNULL(us.user_lookups, 0) + ISNULL(us.user_updates, 0)) DESC,
         ISNULL(ps.reserved_page_count, 0) DESC;
