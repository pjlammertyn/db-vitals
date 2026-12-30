SELECT
    database_name,
    ISNULL(DATEDIFF(HOUR, MAX(CASE WHEN type = 'D' THEN backup_finish_date END), GETDATE()), -1),
    ISNULL(DATEDIFF(HOUR, MAX(CASE WHEN type = 'I' THEN backup_finish_date END), GETDATE()), -1),
    ISNULL(DATEDIFF(MINUTE, MAX(CASE WHEN type = 'L' THEN backup_finish_date END), GETDATE()), -1),
    ISNULL(CAST(DATEDIFF(SECOND, '1970-01-01', MAX(CASE WHEN type = 'D' THEN backup_finish_date END)) AS BIGINT) * 1000, 0),
    ISNULL(CAST(DATEDIFF(SECOND, '1970-01-01', MAX(CASE WHEN type = 'I' THEN backup_finish_date END)) AS BIGINT) * 1000, 0),
    ISNULL(CAST(DATEDIFF(SECOND, '1970-01-01', MAX(CASE WHEN type = 'L' THEN backup_finish_date END)) AS BIGINT) * 1000, 0)
FROM msdb.dbo.backupset
WHERE is_copy_only = 0
GROUP BY database_name;
