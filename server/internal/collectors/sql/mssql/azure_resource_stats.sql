SELECT TOP 1
    ISNULL(CAST(avg_cpu_percent AS FLOAT), 0),
    ISNULL(CAST(avg_data_io_percent AS FLOAT), 0),
    ISNULL(CAST(avg_log_write_percent AS FLOAT), 0),
    ISNULL(CAST(avg_memory_usage_percent AS FLOAT), 0)
FROM sys.dm_db_resource_stats
ORDER BY end_time DESC;
