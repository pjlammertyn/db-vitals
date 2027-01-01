-- SPDX-License-Identifier: MPL-2.0
-- Least-privilege logins and Northwind sample database for local SQL Server testing (docs/collectors.md).
-- Executed automatically by the mssql-init container in dev/compose.yml, or manually via:
--   podman exec dbvitals-mssql /opt/mssql-tools18/bin/sqlcmd \
--     -S 127.0.0.1 -U sa -P 'DevOnly!Pass123' -C -i /opt/db-vitals-init/init-mssql.sql
--
--   dbvitals_ro  : read-only monitoring login (NO sysadmin, NO db_owner, NO ALTER ANY EVENT SESSION)
--   dbvitals_sim : load-simulator login scoped strictly to Northwind (NO sysadmin)

IF DB_ID(N'Northwind') IS NULL
BEGIN
    CREATE DATABASE [Northwind];
END
GO

ALTER DATABASE [Northwind] SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE);
GO

IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'dbvitals_ro')
BEGIN
    CREATE LOGIN [dbvitals_ro] WITH PASSWORD = N'DevOnly!RoPass123', CHECK_POLICY = ON;
END
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'dbvitals_sim')
BEGIN
    CREATE LOGIN [dbvitals_sim] WITH PASSWORD = N'DevOnly!SimPass123', CHECK_POLICY = ON;
END
GO

GRANT VIEW SERVER STATE TO [dbvitals_ro];
GRANT CONNECT ANY DATABASE TO [dbvitals_ro];
GRANT VIEW ANY DEFINITION TO [dbvitals_ro];
GO

USE [msdb];
GO
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'dbvitals_ro')
BEGIN
    CREATE USER [dbvitals_ro] FOR LOGIN [dbvitals_ro];
END
ALTER ROLE [SQLAgentReaderRole] ADD MEMBER [dbvitals_ro];
GO

USE [Northwind];
GO
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'dbvitals_ro')
BEGIN
    CREATE USER [dbvitals_ro] FOR LOGIN [dbvitals_ro];
END
GRANT VIEW DATABASE STATE TO [dbvitals_ro];
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'dbvitals_sim')
BEGIN
    CREATE USER [dbvitals_sim] FOR LOGIN [dbvitals_sim];
END
ALTER ROLE [db_owner] ADD MEMBER [dbvitals_sim];
GO
