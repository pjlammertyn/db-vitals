SELECT TOP 20
    latch_class,
    waiting_requests_count,
    wait_time_ms
FROM sys.dm_os_latch_stats
WHERE wait_time_ms > 0
  AND latch_class NOT IN (N'BUFFER')
ORDER BY wait_time_ms DESC;
