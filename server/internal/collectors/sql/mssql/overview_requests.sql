SELECT
    COUNT(*),
    SUM(CASE WHEN blocking_session_id > 0 THEN 1 ELSE 0 END),
    ISNULL(MAX(CASE WHEN blocking_session_id > 0 THEN wait_time / 1000.0 ELSE 0 END), 0)
FROM sys.dm_exec_requests
WHERE session_id <> @@SPID;
