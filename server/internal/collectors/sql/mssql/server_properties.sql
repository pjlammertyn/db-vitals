SELECT
    CAST(SERVERPROPERTY('ProductVersion') AS NVARCHAR(128)),
    CAST(SERVERPROPERTY('ProductLevel') AS NVARCHAR(64)),
    CAST(SERVERPROPERTY('Edition') AS NVARCHAR(128)),
    cpu_count,
    hyperthread_ratio,
    ISNULL(sql_memory_model_desc, N'')
FROM sys.dm_os_sys_info;
