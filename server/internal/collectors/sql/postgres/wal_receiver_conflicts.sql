SELECT
    pg_is_in_recovery(),
    (SELECT COUNT(*)::bigint FROM pg_stat_wal_receiver),
    COALESCE((SELECT EXTRACT(EPOCH FROM (now() - last_msg_receipt_time))::bigint FROM pg_stat_wal_receiver LIMIT 1), 0),
    COALESCE((SELECT SUM(confl_lock + confl_snapshot + confl_bufferpin + confl_deadlock)::bigint FROM pg_stat_database_conflicts), 0);
