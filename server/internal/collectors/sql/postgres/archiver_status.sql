SELECT
    archived_count::bigint,
    failed_count::bigint,
    COALESCE(EXTRACT(EPOCH FROM (now() - last_failed_time))::bigint, -1),
    COALESCE(EXTRACT(EPOCH FROM (now() - last_archived_time))::bigint, -1)
FROM pg_stat_archiver;
