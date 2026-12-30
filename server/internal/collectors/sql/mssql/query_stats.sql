SELECT TOP 50
    ISNULL(DB_NAME(t.dbid), ''),
    ISNULL(t.text, ''),
    qs.execution_count,
    CAST(qs.total_elapsed_time AS FLOAT) / 1000.0,
    CAST(qs.total_worker_time AS FLOAT) / 1000.0,
    qs.total_logical_reads,
    qs.total_physical_reads,
    qs.total_logical_writes,
    ISNULL(qs.max_grant_kb, 0),
    ISNULL(qs.total_spills, 0)
FROM sys.dm_exec_query_stats qs
OUTER APPLY sys.dm_exec_sql_text(qs.sql_handle) t
ORDER BY qs.total_elapsed_time DESC;
