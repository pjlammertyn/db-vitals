WITH ps AS (
    SELECT
        object_id,
        index_id,
        SUM(used_page_count) AS used_pages
    FROM sys.dm_db_partition_stats
    GROUP BY object_id, index_id
)
SELECT
    ISNULL(SUM(CASE WHEN i.index_id > 0 AND i.is_disabled = 0 AND i.fill_factor BETWEEN 1 AND 70 AND ISNULL(ps.used_pages, 0) >= 1000 THEN 1 ELSE 0 END), 0),
    ISNULL(SUM(CASE WHEN i.index_id > 0 AND i.is_disabled = 1 THEN 1 ELSE 0 END), 0),
    ISNULL(SUM(CASE WHEN i.index_id = 0 AND ISNULL(ps.used_pages, 0) >= 1000 THEN 1 ELSE 0 END), 0)
FROM sys.indexes i
INNER JOIN sys.objects o ON i.object_id = o.object_id
LEFT JOIN ps ON ps.object_id = i.object_id AND ps.index_id = i.index_id
WHERE o.is_ms_shipped = 0
  AND o.type = 'U';
