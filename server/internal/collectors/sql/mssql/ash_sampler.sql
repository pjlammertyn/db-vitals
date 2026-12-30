SELECT
    r.session_id,
    ISNULL(r.blocking_session_id, 0),
    ISNULL(r.wait_type, 'CPU'),
    ISNULL(DB_NAME(r.database_id), ''),
    ISNULL(s.login_name, ''),
    ISNULL(s.program_name, ''),
    ISNULL(s.host_name, ''),
    ISNULL(r.total_elapsed_time, 0),
    ISNULL(r.cpu_time, 0),
    ISNULL(r.logical_reads, 0),
    ISNULL(r.granted_query_memory, 0) * 8,
    ISNULL(t.text, '')
FROM sys.dm_exec_requests r
JOIN sys.dm_exec_sessions s ON r.session_id = s.session_id
OUTER APPLY sys.dm_exec_sql_text(r.sql_handle) t
WHERE r.session_id <> @@SPID AND s.is_user_process = 1;
