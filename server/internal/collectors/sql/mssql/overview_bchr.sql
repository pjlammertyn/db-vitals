SELECT
    CAST(
        CASE WHEN b.cntr_value > 0
            THEN (CAST(a.cntr_value AS FLOAT) / CAST(b.cntr_value AS FLOAT)) * 100.0
            ELSE 100.0
        END AS FLOAT
    ) AS buffer_hit_ratio
FROM sys.dm_os_performance_counters a
JOIN sys.dm_os_performance_counters b
  ON a.object_name = b.object_name
WHERE a.counter_name = 'Buffer cache hit ratio'
  AND b.counter_name = 'Buffer cache hit ratio base'
  AND a.object_name LIKE '%Buffer Manager%';
