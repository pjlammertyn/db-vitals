SELECT
    d.name,
    ISNULL(ars.role_desc, N''),
    ISNULL(CAST(sys.fn_hadr_backup_is_preferred_replica(d.name) AS INT), 1)
FROM sys.databases d
INNER JOIN sys.dm_hadr_database_replica_states drs
    ON d.database_id = drs.database_id
INNER JOIN sys.dm_hadr_availability_replica_states ars
    ON drs.replica_id = ars.replica_id
WHERE ars.is_local = 1;
