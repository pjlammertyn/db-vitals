IF OBJECT_ID(N'master.dbo.CommandLog', N'U') IS NOT NULL
BEGIN
    SELECT
        ISNULL(SUM(CASE WHEN ErrorNumber <> 0 AND StartTime >= DATEADD(DAY, -7, GETDATE()) THEN 1 ELSE 0 END), 0),
        ISNULL(SUM(CASE WHEN CommandType = N'ALTER_INDEX' THEN 1 ELSE 0 END), 0),
        ISNULL(SUM(CASE WHEN CommandType = N'UPDATE_STATISTICS' AND ErrorNumber = 0 THEN 1 ELSE 0 END), 0)
    FROM master.dbo.CommandLog
    WHERE CommandType IN (N'ALTER_INDEX', N'UPDATE_STATISTICS')
      AND StartTime >= DATEADD(DAY, -30, GETDATE());
END;
