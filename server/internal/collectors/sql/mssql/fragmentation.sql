SELECT TOP 25
    DB_NAME(ips.database_id),
    sc.name + N'.' + o.name,
    ISNULL(i.name, CAST(ips.index_id AS NVARCHAR(32)))
        + CASE WHEN ips.partition_number > 1 THEN N' [p' + CAST(ips.partition_number AS NVARCHAR(16)) + N']' ELSE N'' END,
    ISNULL(ips.avg_fragmentation_in_percent, 0),
    ISNULL(ips.page_count, 0)
FROM sys.dm_db_index_physical_stats(DB_ID(), NULL, NULL, NULL, 'LIMITED') ips
INNER JOIN sys.indexes i ON ips.object_id = i.object_id AND ips.index_id = i.index_id
INNER JOIN sys.objects o ON ips.object_id = o.object_id
INNER JOIN sys.schemas sc ON o.schema_id = sc.schema_id
WHERE ips.page_count >= 1000
  AND ips.index_id > 0
  AND ips.alloc_unit_type_desc = N'IN_ROW_DATA'
  AND ips.avg_fragmentation_in_percent >= 5.0
  AND o.is_ms_shipped = 0
ORDER BY ips.avg_fragmentation_in_percent DESC;
