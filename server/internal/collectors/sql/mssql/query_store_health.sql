SELECT
    ISNULL(desired_state_desc, N'OFF'),
    ISNULL(actual_state_desc, N'OFF'),
    ISNULL(current_storage_size_mb, 0),
    ISNULL(max_storage_size_mb, 0),
    ISNULL(readonly_reason, 0)
FROM sys.database_query_store_options;
