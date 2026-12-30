SELECT
    RTRIM(object_name),
    RTRIM(counter_name),
    RTRIM(instance_name),
    cntr_value
FROM sys.dm_os_performance_counters
WHERE counter_name IN (
    'SQL Compilations/sec',
    'SQL Re-Compilations/sec',
    'Page Splits/sec',
    'Lazy writes/sec',
    'Lock Waits/sec',
    'Memory Grants Pending',
    'Transactions/sec'
);
