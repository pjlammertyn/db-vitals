<!-- SPDX-License-Identifier: MPL-2.0 -->

# Five-Tier Read-Only Collector Engine

Every monitored target runs five independent read-only polling tiers plus user-triggered on-demand fetches. All target SQL queries live in standalone `.sql` files bundled at compile time via `//go:embed` under [`server/internal/collectors/sql/`](../server/internal/collectors/sql/) and manifested in [`queries.go`](../server/internal/collectors/queries.go).

---

## 1. Read-Only Session & Transport Guarantees

- **PostgreSQL (`postgres.go`):** Enforces `default_transaction_read_only = on`, per-tier `statement_timeout`, and `lock_timeout = 250` on connect. Minimum role: `pg_monitor` (optional: `pg_stat_statements`, `pg_buffercache`, `pg_read_server_files`). Never grant `SUPERUSER`, `CREATEDB`, `CREATEROLE`, or write privileges.
- **SQL Server (`mssql.go`):** Passes `ApplicationIntent=ReadOnly` + `encrypt=true`, per-tier context timeouts, and executes `SET LOCK_TIMEOUT 250;` on connect. Minimum permissions: `VIEW SERVER STATE` (SQL 2022+: `VIEW SERVER PERFORMANCE STATE` + `VIEW SERVER SECURITY STATE`), `CONNECT ANY DATABASE`, `VIEW ANY DEFINITION`, and optional `msdb` `SQLAgentReaderRole`. Never grant `sysadmin`, `db_owner`, `serveradmin`, or `ALTER ANY EVENT SESSION`.
- **Target TLS:** Defaults to `tls_mode = 'verify-full'` (supports `verify-ca`, `require`, and explicit opt-in `trust-cert-unsafe`, which logs an audit event, emits a Health Check finding, and raises the UI warning banner).
- **Pre-persistence redaction:** SQL text, compiled parameters, and deadlock input buffers run through `security.Redact*` before storage unless `--unsafe-allow-raw-literals` is set.
- **Static CI gate:** `readonly_sql_test.go` verifies zero forbidden SQL verbs across both Go code and every embedded `.sql` file, and prohibits `InsecureIgnoreHostKey`.

---

## 2. Polling Tiers

| Tier | Default Interval | Timeout | Collectors |
| --- | --- | --- | --- |
| **Tier 1: ASH Sampler** | **1s** | 500 ms | `ash_sampler` (bounded `10,000`/target ring buffer) |
| **Tier 2: Live Overview** | **5s** (`poll_interval_s`) | 3 s | `overview_snapshot` |
| **Tier 3: High-Res Perf** | **1m** | 5 s | `wait_stats`, `perfmon_stats`, `file_io_stats`, `tempdb_stats`, `memory_grants`, `locks_and_latches`, `session_stats`, opt-in `host_telemetry` |
| **Tier 4: Deep Telemetry** | **5m** | 10 s | `query_stats`, `procedure_stats`, `query_store`, `memory_clerks`, `deadlocks`, `blocked_process_report`, `running_jobs`, `hadr_status`, `support_services`, `error_log`, `database_space`, `table_growth`, `schema_objects`, `index_usage_history` |
| **Tier 5: Audit & Capacity** | **Daily** (`run_at_hhmm` + spread `< 60m`) | 30 s | `server_config`, `database_config`, `trace_flags`, `server_properties`, `default_trace`, `missing_indexes`, `unused_duplicate_indexes`, `health_check_rules` |

### On-Demand Fetches (Never Continuously Polled)
- Full SQL text lookup (`GET /api/v1/targets/{id}/sql/{sql_hash}`).
- Estimated/actual execution plan fetch (`POST /api/v1/targets/{id}/sql/{sql_hash}/fetch-plan`) with depth-64 XXE-safe XML parsing (`plans.go`).
- Bounded index fragmentation scan (`GET /api/v1/targets/{id}/indexes?view=fragmentation`).

> Note: Secondary Tier 4/5 collectors whose optional DMVs, XE sessions, or extensions are not yet wired return empty results cleanly without crashing or spamming alerts.

---

## 3. Cloud Platform Auto-Detection Matrix

On connect/test, `DetectPlatform` probes engine metadata (`SERVERPROPERTY('EngineEdition')`, `@@VERSION`, `rdsadmin`, `cloudsqladmin`, `azure_pg_admin`) and cleanly skips unsupported collectors in `collector_runs` with `status = 'skipped'`:

| Collector | On-Prem / VM | Azure SQL DB | Azure SQL MI | AWS RDS (MSSQL) |
| --- | :---: | :---: | :---: | :---: |
| Core ASH / Snapshot / Waits / Perfmon / I/O / TempDB | Enabled | Enabled | Enabled | Enabled |
| Query Stats / Query Store / Memory Grants / Clerks | Enabled | Enabled | Enabled | Enabled |
| `running_jobs` | Enabled | Skipped | Enabled | Enabled |
| `trace_flags` | Enabled | Skipped | Enabled | Skipped |
| `default_trace` | Enabled | Skipped | Skipped | Skipped |
| `support_services` | Enabled | Skipped | Skipped | Skipped |
| `error_log` | Enabled | Skipped | Enabled | Enabled |

PostgreSQL targets automatically skip MSSQL-only collectors (`procedure_stats`, `query_store`, `blocked_process_report`, `running_jobs`, `support_services`, `trace_flags`, `default_trace`), while enabling `session_stats` (including autovacuum worker saturation & wraparound activity), `file_io_stats` (`pg_statio_user_*` block read deltas), `memory_clerks` (optional `pg_buffercache` top objects & index share), `perfmon_stats` (database/WAL/checkpointer-or-bgwriter write+sync time & delta ratios/`pg_stat_statements_info`), `hadr_status` (streaming replication + byte lag, slots, WAL receiver, conflicts, archiver), `database_config` (data types, unindexed FKs, duplicate/invalid indexes, index-to-table ratio, missing PKs, scaling/vacuum/XID/MXID, collation), `server_properties` (superusers, `public` CREATE, outdated extensions, `pgaudit`, optional `pg_hba_file_rules`), and `unused_duplicate_indexes`.

SQL Server targets wire read-only integrity, index, and statistics observability without ever executing `DBCC CHECKDB`, `ALTER INDEX`, or `UPDATE STATISTICS`, or installing target objects:
- `database_config`: `sys.databases` (`state_desc`, `is_read_only`, `page_verify_option_desc`, `is_auto_shrink_on`, `is_auto_close_on`, `is_trustworthy_on`, `is_auto_create_stats_on`, `is_auto_update_stats_on`, `DATABASEPROPERTYEX(..., 'LastGoodCheckDbTime')`), AG replica awareness (`sys.dm_hadr_availability_replica_states`, `sys.fn_hadr_backup_is_preferred_replica`), `msdb.dbo.suspect_pages` (skipped on `azure_sql_db`), stats health (`sys.dm_db_stats_properties` using Ola's `SQRT(rows * 1000)` / `>= 20%` threshold and `no_recompute`), paused resumable index rebuilds (`sys.index_resumable_operations`, SQL 2017+), index hygiene (low `fill_factor`, disabled indexes, large heaps), and optional zero-footprint reads of a pre-existing `master.dbo.CommandLog` (Ola Hallengren `DBCC_%`, `ALTER_INDEX`, and `UPDATE_STATISTICS` outcomes, errors, and `PHYSICAL_ONLY`/`NOINDEX` coverage).
- `unused_duplicate_indexes`: populates `index_cache` (`unused` via `sys.dm_db_index_usage_stats` and `duplicate` exact-key groups via `sys.indexes`/`sys.index_columns`, feeding `IDX_UNUSED_PRESENT`, `MSSQL_DUPLICATE_INDEXES`, and FinOps waste).
- On-demand `fragmentation.sql`: aligned with Ola/Microsoft defaults (`page_count >= 1000`, `avg_fragmentation_in_percent >= 5.0`, `index_id > 0`, `IN_ROW_DATA`, `is_ms_shipped = 0`, partition labels, `'LIMITED'` mode).
- `running_jobs`: joins latest `msdb.dbo.sysjobactivity` and `msdb.dbo.sysjobhistory` (`step_id = 0`) outcomes/durations and tracks `failed_agent_jobs`, `failed_integrity_jobs`, and `failed_index_opt_jobs`.
- `error_log`: bounded parameterized `xp_readerrorlog` scan (last 7 days; degrades cleanly on `permission_denied`) filtering `823`/`824`/`825` I/O corruption events, non-zero `CHECKDB found ...` errors, and 24-hour failed logins (`Error 18456`).
- `database_space`: enriches `database_space` with `msdb.dbo.backupset` Full/Diff/Log ages (skipped on `azure_sql_db`), `sys.dm_db_log_info` VLF counts, and `sys.dm_os_volume_stats` OS volume free space (no host SSH/WinRM needed).
- `server_properties` & `support_services`: `sys.dm_os_sys_info` (version, edition, CPU, LPIM memory model), `sys.dm_server_memory_dumps`, `sys.dm_server_services` (IFI & SQL Agent status), and read-only security posture (`sa` enabled, `sysadmin` count, weak SQL login policy, unencrypted client connections, expiring certificates).
- `deadlocks`: reads SQL Server's already-running built-in `system_health` ring buffer (`xml_deadlock_report`), redacts literals, computes deterministic 16-char signatures, and stores events in `diagnostic_events` (zero XE session creation).
- `query_store` & `procedure_stats`: monitors `sys.database_query_store_options` mismatches, `sys.dm_db_tuning_recommendations` active plan regressions, and `sys.dm_exec_procedure_stats` deltas (into `query_stats` stream).
- `locks_and_latches`: `sys.dm_os_latch_stats` deltas (into `wait_stats` stream) plus `sys.dm_os_waiting_tasks` decoding of TempDB `PAGELATCH_*` PFS/GAM/SGAM allocation contention.
- Identity exhaustion & Azure SQL DB: `database_config` audits `sys.identity_columns` range consumption (`>= 75%` / `>= 90%`), and `overview_snapshot` polls `sys.dm_db_resource_stats` when `platform == 'azure_sql_db'`.

---

## 4. Opt-In Agentless Host OS & Hypervisor Telemetry

Disabled by default (`host_telemetry_kind = 'none'`). Implemented in [`server/internal/collectors/host.go`](../server/internal/collectors/host.go):

| Kind | Protocol & Hardening |
| --- | --- |
| `linux_ssh` | SSH key auth with **mandatory pinned `host_key_fingerprint`** (`ssh.FingerprintSHA256`, constant-time compare); executes only fixed constant reads of `/proc/stat`, `/proc/meminfo`, `/proc/diskstats`, `/proc/net/dev` (zero arbitrary command execution). |
| `windows_winrm`, `vmware`, `hyperv` | **HTTPS-only** with strict TLS 1.2+ certificate verification, disabled redirects, 5s timeout, 64 KB response cap. |

Host telemetry failures degrade only the `System` overview panel and never interrupt database polling.

---

## 5. Per-Collector Scheduling & Backoff

Implemented in [`server/internal/collectors/engine.go`](../server/internal/collectors/engine.go):
- `collector_schedules` overrides enable/disable, `interval_s`, `timeout_ms`, `run_at_hhmm`, and `spread_max_m` with hot reload via `PUT /api/v1/targets/{id}/schedules`.
- Tier 5 daily collectors add crypto-random jitter `0..spread_max_m` minutes to avoid fleet-wide thundering herds.
- Failures apply exponential backoff `5s -> 10s -> 30s -> max 60s` and emit `collector_status: degraded` over SSE.
