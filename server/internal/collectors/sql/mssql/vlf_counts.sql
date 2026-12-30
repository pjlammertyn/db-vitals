SELECT
    d.name,
    COUNT(*)
FROM sys.databases d
CROSS APPLY sys.dm_db_log_info(d.database_id) li
WHERE d.state_desc = N'ONLINE'
GROUP BY d.name;
