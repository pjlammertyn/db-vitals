SELECT
    vs.volume_mount_point,
    CAST(vs.total_bytes / 1048576.0 AS FLOAT),
    CAST(vs.available_bytes / 1048576.0 AS FLOAT),
    CASE WHEN vs.total_bytes > 0 THEN CAST(100.0 * vs.available_bytes / vs.total_bytes AS FLOAT) ELSE 100.0 END
FROM sys.master_files mf
CROSS APPLY sys.dm_os_volume_stats(mf.database_id, mf.file_id) vs
GROUP BY vs.volume_mount_point, vs.total_bytes, vs.available_bytes;
