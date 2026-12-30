SELECT
    COALESCE(wait_event_type, 'CPU'),
    COALESCE(wait_event, 'CPU'),
    COUNT(*)::bigint
FROM pg_stat_activity
WHERE state = 'active'
GROUP BY 1, 2;
