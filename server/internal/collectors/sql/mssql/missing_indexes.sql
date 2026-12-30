SELECT TOP 25
    ISNULL(d.statement, ''),
    ISNULL(d.equality_columns, ''),
    ISNULL(d.inequality_columns, ''),
    ISNULL(d.included_columns, ''),
    ISNULL(gs.user_seeks, 0)
FROM sys.dm_db_missing_index_groups g
JOIN sys.dm_db_missing_index_group_stats gs ON gs.group_handle = g.index_group_handle
JOIN sys.dm_db_missing_index_details d ON g.index_handle = d.index_handle
ORDER BY gs.user_seeks DESC;
