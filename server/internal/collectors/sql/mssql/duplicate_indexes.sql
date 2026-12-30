WITH ps AS (
    SELECT
        object_id,
        index_id,
        SUM(used_page_count) AS used_pages
    FROM sys.dm_db_partition_stats
    GROUP BY object_id, index_id
),
idx AS (
    SELECT
        i.object_id,
        sc.name + N'.' + o.name AS table_name,
        i.index_id,
        ISNULL(i.name, CAST(i.index_id AS NVARCHAR(32))) AS index_name,
        ISNULL(ps.used_pages, 0) AS used_pages,
        STUFF((
            SELECT N', ' + c.name + CASE WHEN ic.is_descending_key = 1 THEN N' DESC' ELSE N'' END
            FROM sys.index_columns ic
            INNER JOIN sys.columns c ON ic.object_id = c.object_id AND ic.column_id = c.column_id
            WHERE ic.object_id = i.object_id
              AND ic.index_id = i.index_id
              AND ic.is_included_column = 0
              AND ic.key_ordinal > 0
            ORDER BY ic.key_ordinal
            FOR XML PATH(''), TYPE
        ).value('.', 'NVARCHAR(MAX)'), 1, 2, N'') AS key_cols
    FROM sys.indexes i
    INNER JOIN sys.objects o ON i.object_id = o.object_id
    INNER JOIN sys.schemas sc ON o.schema_id = sc.schema_id
    LEFT JOIN ps ON ps.object_id = i.object_id AND ps.index_id = i.index_id
    WHERE o.is_ms_shipped = 0
      AND o.type = 'U'
      AND i.index_id > 0
      AND i.is_disabled = 0
),
grouped AS (
    SELECT
        object_id,
        table_name,
        key_cols,
        COUNT(*) AS dup_count,
        SUM(used_pages) AS total_pages
    FROM idx
    WHERE key_cols IS NOT NULL AND key_cols <> N''
    GROUP BY object_id, table_name, key_cols
    HAVING COUNT(*) > 1
)
SELECT TOP 50
    g.table_name,
    ISNULL(STUFF((
        SELECT N', ' + i2.index_name
        FROM idx i2
        WHERE i2.object_id = g.object_id
          AND i2.key_cols = g.key_cols
        ORDER BY i2.index_id
        FOR XML PATH(''), TYPE
    ).value('.', 'NVARCHAR(MAX)'), 1, 2, N''), N''),
    CAST(g.dup_count AS BIGINT),
    CAST(g.total_pages * 8.0 / 1024.0 AS FLOAT)
FROM grouped g
ORDER BY g.total_pages DESC;
