SELECT
    wal_records::bigint,
    wal_fpi::bigint,
    wal_bytes::bigint
FROM pg_stat_wal;
