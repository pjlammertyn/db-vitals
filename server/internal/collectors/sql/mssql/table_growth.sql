SELECT TOP 100
    ISNULL(DB_NAME(), ''),
    ISNULL(sc.name, ''),
    ISNULL(t.name, ''),
    SUM(CASE WHEN ps.index_id IN (0, 1) THEN ps.row_count ELSE 0 END) AS row_count,
    CAST(SUM(ps.reserved_page_count) * 8.0 / 1024.0 AS float) AS reserved_mb,
    CAST(SUM(CASE WHEN ps.index_id IN (0, 1) THEN ps.used_page_count ELSE 0 END) * 8.0 / 1024.0 AS float) AS data_mb,
    CAST(SUM(CASE WHEN ps.index_id > 1 THEN ps.used_page_count ELSE 0 END) * 8.0 / 1024.0 AS float) AS index_mb,
    CAST(SUM(CASE WHEN ps.reserved_page_count > ps.used_page_count THEN ps.reserved_page_count - ps.used_page_count ELSE 0 END) * 8.0 / 1024.0 AS float) AS unused_mb
FROM sys.tables t
JOIN sys.schemas sc ON t.schema_id = sc.schema_id
JOIN sys.dm_db_partition_stats ps ON t.object_id = ps.object_id
WHERE t.is_ms_shipped = 0
GROUP BY sc.name, t.name
ORDER BY SUM(ps.reserved_page_count) DESC;
