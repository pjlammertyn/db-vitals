SELECT
    COALESCE(application_name, ''),
    COALESCE(state, ''),
    COALESCE(sync_state, ''),
    COALESCE(EXTRACT(EPOCH FROM replay_lag) * 1000, 0)::bigint,
    COALESCE(pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn), 0)::bigint
FROM pg_stat_replication;
