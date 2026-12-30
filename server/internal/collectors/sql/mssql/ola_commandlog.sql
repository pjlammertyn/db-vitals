IF OBJECT_ID(N'master.dbo.CommandLog', N'U') IS NOT NULL
BEGIN
    SELECT
        ISNULL(DatabaseName, N''),
        ISNULL(MIN(CASE WHEN ErrorNumber = 0 AND EndTime IS NOT NULL THEN DATEDIFF(DAY, EndTime, GETDATE()) END), -1),
        ISNULL(SUM(CASE WHEN ErrorNumber <> 0 AND StartTime >= DATEADD(DAY, -7, GETDATE()) THEN 1 ELSE 0 END), 0),
        ISNULL(SUM(CASE WHEN UPPER(ISNULL(Command, N'')) LIKE N'%PHYSICAL_ONLY%' OR UPPER(ISNULL(Command, N'')) LIKE N'%NOINDEX%' THEN 1 ELSE 0 END), 0),
        ISNULL(SUM(CASE WHEN CommandType = N'DBCC_CHECKDB' AND ErrorNumber = 0 AND UPPER(ISNULL(Command, N'')) NOT LIKE N'%PHYSICAL_ONLY%' AND UPPER(ISNULL(Command, N'')) NOT LIKE N'%NOINDEX%' THEN 1 ELSE 0 END), 0)
    FROM master.dbo.CommandLog
    WHERE CommandType LIKE N'DBCC_%'
      AND StartTime >= DATEADD(DAY, -30, GETDATE())
    GROUP BY ISNULL(DatabaseName, N'');
END;
