SELECT
    ISNULL(SUM(CASE
        WHEN sp.rows >= 500 AND sp.modification_counter > 0
         AND (CAST(sp.modification_counter AS FLOAT) >= SQRT(CAST(sp.rows AS FLOAT) * 1000.0)
              OR CAST(sp.modification_counter AS FLOAT) / CAST(sp.rows AS FLOAT) >= 0.20)
        THEN 1 ELSE 0 END), 0),
    ISNULL(SUM(CASE WHEN s.no_recompute = 1 THEN 1 ELSE 0 END), 0)
FROM sys.stats s
INNER JOIN sys.objects o ON s.object_id = o.object_id
CROSS APPLY sys.dm_db_stats_properties(s.object_id, s.stats_id) sp
WHERE o.is_ms_shipped = 0
  AND o.type = 'U';
