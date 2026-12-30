SELECT
    ag.name,
    ar.replica_server_name,
    ISNULL(ars.role_desc, ''),
    ISNULL(ars.synchronization_health_desc, '')
FROM sys.dm_hadr_availability_replica_states ars
JOIN sys.availability_replicas ar ON ars.replica_id = ar.replica_id
JOIN sys.availability_groups ag ON ars.group_id = ag.group_id;
