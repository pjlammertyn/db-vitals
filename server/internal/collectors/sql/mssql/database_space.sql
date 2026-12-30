SELECT
    d.name,
    d.state_desc,
    d.recovery_model_desc,
    d.log_reuse_wait_desc,
    ISNULL(SUM(CASE WHEN mf.type = 0 THEN CAST(mf.size AS FLOAT) / 128.0 ELSE 0 END), 0),
    ISNULL(SUM(CASE WHEN mf.type = 1 THEN CAST(mf.size AS FLOAT) / 128.0 ELSE 0 END), 0)
FROM sys.databases d
LEFT JOIN sys.master_files mf ON d.database_id = mf.database_id
GROUP BY d.name, d.state_desc, d.recovery_model_desc, d.log_reuse_wait_desc;
