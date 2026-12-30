SELECT
    num_timed::bigint,
    num_requested::bigint,
    write_time::double precision,
    sync_time::double precision,
    buffers_written::bigint
FROM pg_stat_checkpointer;
