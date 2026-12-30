SELECT
    ISNULL(COUNT(*), 0),
    ISNULL(SUM(CASE WHEN DATEDIFF(HOUR, last_pause_time, GETDATE()) >= 24 THEN 1 ELSE 0 END), 0)
FROM sys.index_resumable_operations
WHERE state_desc = N'PAUSED';
