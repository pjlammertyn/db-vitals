SELECT
    (SELECT COUNT(*) FROM sys.sql_logins WHERE sid = 0x01 AND is_disabled = 0),
    (SELECT COUNT(*)
     FROM sys.server_role_members rm
     INNER JOIN sys.server_principals sp ON rm.member_principal_id = sp.principal_id
     WHERE rm.role_principal_id = 3
       AND sp.is_disabled = 0
       AND sp.name NOT LIKE N'NT SERVICE\%'
       AND sp.name NOT LIKE N'NT AUTHORITY\%'),
    (SELECT COUNT(*) FROM sys.sql_logins WHERE is_disabled = 0 AND (is_policy_checked = 0 OR is_expiration_checked = 0)),
    (SELECT COUNT(*) FROM sys.dm_exec_connections WHERE encrypt_option = N'FALSE' AND net_transport <> N'Shared memory'),
    (SELECT COUNT(*) FROM sys.certificates WHERE name NOT LIKE N'##%' AND expiry_date < DATEADD(DAY, 30, GETDATE()));
