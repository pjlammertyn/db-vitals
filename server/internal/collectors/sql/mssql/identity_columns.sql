WITH id_usage AS (
    SELECT
        CASE t.name
            WHEN N'tinyint' THEN CAST(TRY_CONVERT(FLOAT, ic.last_value) * 100.0 / 255.0 AS FLOAT)
            WHEN N'smallint' THEN CAST(TRY_CONVERT(FLOAT, ic.last_value) * 100.0 / 32767.0 AS FLOAT)
            WHEN N'int' THEN CAST(TRY_CONVERT(FLOAT, ic.last_value) * 100.0 / 2147483647.0 AS FLOAT)
            WHEN N'bigint' THEN CAST(TRY_CONVERT(FLOAT, ic.last_value) * 100.0 / 9223372036854775807.0 AS FLOAT)
            ELSE 0.0
        END AS pct_used
    FROM sys.identity_columns ic
    INNER JOIN sys.objects o ON ic.object_id = o.object_id
    INNER JOIN sys.types t ON ic.system_type_id = t.system_type_id AND ic.user_type_id = t.user_type_id
    WHERE o.is_ms_shipped = 0
      AND o.type = 'U'
      AND ic.last_value IS NOT NULL
)
SELECT
    ISNULL(SUM(CASE WHEN pct_used >= 75.0 THEN 1 ELSE 0 END), 0),
    ISNULL(SUM(CASE WHEN pct_used >= 90.0 THEN 1 ELSE 0 END), 0),
    ISNULL(MAX(pct_used), 0.0)
FROM id_usage;
