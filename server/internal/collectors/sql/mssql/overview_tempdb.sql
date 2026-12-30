SELECT
    CAST(
        ISNULL(
            SUM(
                user_object_reserved_page_count
                + internal_object_reserved_page_count
                + version_store_reserved_page_count
            ),
            0
        ) AS FLOAT
    ) / 128.0
FROM tempdb.sys.dm_db_file_space_usage;
