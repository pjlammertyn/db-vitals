SELECT
    COALESCE(SUM(tup_fetched), 0)::bigint,
    COALESCE(SUM(tup_returned), 0)::bigint,
    COALESCE(SUM(deadlocks), 0)::bigint,
    COALESCE(SUM(temp_files), 0)::bigint,
    COALESCE(SUM(temp_bytes), 0)::bigint,
    COALESCE(SUM(blks_hit), 0)::bigint,
    COALESCE(SUM(blks_read), 0)::bigint,
    COALESCE(SUM(conflicts), 0)::bigint,
    COALESCE(SUM(checksum_failures), 0)::bigint
FROM pg_stat_database;
