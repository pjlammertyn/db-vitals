SELECT
    ISNULL(COUNT(*), 0),
    ISNULL(SUM(CAST(error_count AS BIGINT)), 0)
FROM msdb.dbo.suspect_pages
WHERE event_type IN (1, 2, 3);
