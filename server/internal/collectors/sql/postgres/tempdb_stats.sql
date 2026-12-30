SELECT COALESCE(SUM(temp_bytes), 0)::float / (1024 * 1024)
FROM pg_stat_database;
