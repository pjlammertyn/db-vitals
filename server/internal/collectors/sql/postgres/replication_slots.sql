SELECT
    slot_name,
    slot_type,
    active,
    COALESCE(wal_status, ''),
    COALESCE(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn), 0)::bigint AS retained_wal_bytes
FROM pg_replication_slots;
