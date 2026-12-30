WITH ps AS (
    SELECT
        object_id,
        index_id,
        SUM(used_page_count) AS used_pages
    FROM sys.dm_db_partition_stats
    GROUP BY object_id, index_id
)
SELECT TOP 50
    sc.name + N'.' + o.name,
    ISNULL(i.name, N''),
    ISNULL(u.user_updates, 0),
    CAST(ISNULL(ps.used_pages, 0) * 8.0 / 1024.0 AS FLOAT)
FROM sys.dm_db_index_usage_stats u
INNER JOIN sys.indexes i ON u.object_id = i.object_id AND u.index_id = i.index_id
INNER JOIN sys.objects o ON i.object_id = o.object_id
INNER JOIN sys.schemas sc ON o.schema_id = sc.schema_id
LEFT JOIN ps ON ps.object_id = i.object_id AND ps.index_id = i.index_id
WHERE u.database_id = DB_ID()
  AND i.index_id > 1
  AND i.is_primary_key = 0
  AND i.is_unique_constraint = 0
  AND i.is_unique = 0
  AND i.is_disabled = 0
  AND o.is_ms_shipped = 0
  AND o.type = 'U'
  AND u.user_seeks = 0
  AND u.user_scans = 0
  AND u.user_lookups = 0
  AND u.user_updates > 0
ORDER BY ISNULL(ps.used_pages, 0) DESC;
