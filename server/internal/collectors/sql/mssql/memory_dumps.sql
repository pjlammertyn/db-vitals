SELECT
    ISNULL(COUNT(*), 0),
    ISNULL(SUM(CASE WHEN creation_time >= DATEADD(DAY, -30, GETDATE()) THEN 1 ELSE 0 END), 0)
FROM sys.dm_server_memory_dumps;
