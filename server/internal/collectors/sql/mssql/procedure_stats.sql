SELECT TOP 30
    DB_NAME(database_id),
    ISNULL(OBJECT_SCHEMA_NAME(object_id, database_id) + N'.' + OBJECT_NAME(object_id, database_id), CAST(object_id AS NVARCHAR(32))),
    execution_count,
    CAST(total_elapsed_time / 1000.0 AS FLOAT),
    CAST(total_worker_time / 1000.0 AS FLOAT),
    total_logical_reads,
    total_physical_reads,
    total_logical_writes
FROM sys.dm_exec_procedure_stats
WHERE database_id = DB_ID()
ORDER BY total_worker_time DESC;
