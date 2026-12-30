SELECT
    d.name,
    d.state_desc,
    CAST(d.is_read_only AS INT),
    ISNULL(d.page_verify_option_desc, N''),
    CAST(d.is_auto_shrink_on AS INT),
    CAST(d.is_auto_close_on AS INT),
    CAST(d.is_trustworthy_on AS INT),
    CASE
        WHEN TRY_CONVERT(DATETIME2, DATABASEPROPERTYEX(d.name, 'LastGoodCheckDbTime')) IS NULL
          OR TRY_CONVERT(DATETIME2, DATABASEPROPERTYEX(d.name, 'LastGoodCheckDbTime')) <= '1900-01-02' THEN -1
        ELSE DATEDIFF(DAY, TRY_CONVERT(DATETIME2, DATABASEPROPERTYEX(d.name, 'LastGoodCheckDbTime')), SYSUTCDATETIME())
    END,
    CAST(d.is_auto_create_stats_on AS INT),
    CAST(d.is_auto_update_stats_on AS INT)
FROM sys.databases d
WHERE d.name <> N'tempdb'
  AND d.source_database_id IS NULL;
