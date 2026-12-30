SELECT TOP 30
    type,
    CAST(SUM(pages_kb) AS FLOAT) / 1024.0,
    CAST(SUM(awe_allocated_kb) AS FLOAT) / 1024.0,
    CAST(SUM(virtual_memory_committed_kb) AS FLOAT) / 1024.0
FROM sys.dm_os_memory_clerks
GROUP BY type
ORDER BY SUM(pages_kb) DESC;
