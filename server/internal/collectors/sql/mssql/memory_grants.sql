SELECT
    session_id,
    ISNULL(requested_memory_kb, 0),
    ISNULL(granted_memory_kb, 0),
    ISNULL(used_memory_kb, 0),
    ISNULL(max_used_memory_kb, 0),
    ISNULL(wait_time_ms, 0),
    CASE WHEN grant_time IS NULL THEN 1 ELSE 0 END,
    ISNULL(dop, 0)
FROM sys.dm_exec_query_memory_grants;
