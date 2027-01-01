SELECT TOP 500
    ISNULL(DB_NAME(), ''),
    ISNULL(sc.name, ''),
    RTRIM(o.type),
    ISNULL(o.name, ''),
    CONVERT(varchar(30), o.modify_date, 126)
FROM sys.objects o
JOIN sys.schemas sc ON o.schema_id = sc.schema_id
WHERE o.is_ms_shipped = 0
  AND o.type IN ('U', 'V', 'P', 'FN', 'IF', 'TF', 'TR')
ORDER BY o.modify_date DESC, sc.name, o.name;
