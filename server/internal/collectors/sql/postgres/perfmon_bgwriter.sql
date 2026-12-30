SELECT
    checkpoints_timed::bigint,
    checkpoints_req::bigint,
    checkpoint_write_time::double precision,
    checkpoint_sync_time::double precision,
    buffers_checkpoint::bigint,
    buffers_clean::bigint,
    maxwritten_clean::bigint,
    buffers_alloc::bigint
FROM pg_stat_bgwriter;
