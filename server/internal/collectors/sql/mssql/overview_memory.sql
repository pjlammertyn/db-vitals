SELECT
    CAST(total_physical_memory_kb AS FLOAT),
    CAST(available_physical_memory_kb AS FLOAT)
FROM sys.dm_os_sys_memory;
