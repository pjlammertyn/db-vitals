SELECT
    COALESCE(SUM(xact_commit + xact_rollback), 0),
    COALESCE(CASE WHEN SUM(blks_hit + blks_read) > 0 THEN 100.0 * SUM(blks_hit) / SUM(blks_hit + blks_read) ELSE 100 END, 100),
    COALESCE(SUM(temp_bytes), 0)::float / (1024 * 1024)
FROM pg_stat_database;
