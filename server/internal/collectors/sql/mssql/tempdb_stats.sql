SELECT
    CAST(ISNULL(SUM(user_object_reserved_page_count), 0) AS FLOAT) / 128.0,
    CAST(ISNULL(SUM(internal_object_reserved_page_count), 0) AS FLOAT) / 128.0,
    CAST(ISNULL(SUM(version_store_reserved_page_count), 0) AS FLOAT) / 128.0,
    CAST(ISNULL(SUM(unallocated_extent_page_count), 0) AS FLOAT) / 128.0,
    CAST(ISNULL(SUM(mixed_extent_page_count), 0) AS FLOAT) / 128.0
FROM tempdb.sys.dm_db_file_space_usage;
