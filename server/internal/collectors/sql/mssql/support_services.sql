SELECT
    servicename,
    ISNULL(status_desc, N''),
    ISNULL(startup_type_desc, N''),
    ISNULL(instant_file_initialization_enabled, N'')
FROM sys.dm_server_services;
