SELECT TOP 1
    CAST(ISNULL(x.sql_cpu, 0) AS FLOAT) AS sql_cpu_pct,
    CAST(ISNULL(CASE WHEN (100 - x.sys_idle - x.sql_cpu) > 0 THEN (100 - x.sys_idle - x.sql_cpu) ELSE 0 END, 0) AS FLOAT) AS other_cpu_pct,
    (SELECT cpu_count FROM sys.dm_os_sys_info) AS cpu_count
FROM (
    SELECT TOP 1
        CAST(record AS XML).value('(./Record/SchedulerMonitorEvent/SystemHealth/ProcessUtilization)[1]', 'int') AS sql_cpu,
        CAST(record AS XML).value('(./Record/SchedulerMonitorEvent/SystemHealth/SystemIdle)[1]', 'int') AS sys_idle
    FROM sys.dm_os_ring_buffers
    WHERE ring_buffer_type = N'RING_BUFFER_SCHEDULER_MONITOR'
      AND record LIKE N'%<SystemHealth>%'
    ORDER BY [timestamp] DESC
) x;
