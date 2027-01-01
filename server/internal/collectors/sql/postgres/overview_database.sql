SELECT
    COALESCE(SUM(xact_commit + xact_rollback), 0),
    COALESCE(CASE WHEN SUM(blks_hit + blks_read) > 0 THEN 100.0 * SUM(blks_hit) / SUM(blks_hit + blks_read) ELSE 100 END, 100),
    COALESCE(SUM(temp_bytes), 0)::float / (1024 * 1024),
    COALESCE(SUM(blks_read), 0),
    COALESCE(SUM(blk_read_time), 0)::float,
    COALESCE(SUM(blk_write_time), 0)::float
FROM pg_stat_database;
