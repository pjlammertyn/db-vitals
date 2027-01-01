SELECT
    COUNT(DISTINCT r.session_id),
    ISNULL(SUM(CASE WHEN r.blocking_session_id > 0 THEN 1 ELSE 0 END), 0),
    ISNULL(MAX(CASE WHEN r.blocking_session_id > 0 THEN r.wait_time / 1000.0 ELSE 0 END), 0),
    COUNT(DISTINCT CASE WHEN s.program_name = 'db-vitals' THEN r.session_id END)
FROM sys.dm_exec_requests r
JOIN sys.dm_exec_sessions s ON r.session_id = s.session_id
WHERE r.session_id <> @@SPID AND s.is_user_process = 1;
