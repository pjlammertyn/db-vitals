SELECT
    ISNULL(wait_type, N''),
    ISNULL(resource_description, N'')
FROM sys.dm_os_waiting_tasks
WHERE wait_type LIKE N'PAGELATCH_%'
  AND resource_description LIKE N'2:%';
