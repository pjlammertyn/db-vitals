<!-- SPDX-License-Identifier: MPL-2.0 -->

# Alerting, Dynamic Baselines, Health Checks, FinOps & MCP

Implementation: [`server/internal/alerting/`](../server/internal/alerting/), [`server/internal/intelligence/`](../server/internal/intelligence/), and [`server/internal/mcp/`](../server/internal/mcp/).

---

## 1. Alarm Engine & Dynamic Baselines

### Default Alarm Catalog (`alarm_templates` id `default-all`)
Seeded on startup and cloneable/applicable to target lists or groups via `POST /api/v1/alarm-templates/{id}/apply`:
- **CPU:** `cpu_pct` (75%/90%, 60s), `host_cpu_pct` (85%/95%), `cpu_ready_ms` (20ms/50ms).
- **Memory & Waits:** `mem_pct` (85%/95%), `ple_sec` (`< 300s` / `< 120s`), `memory_grants_pending` (`>= 1` / `>= 5`), `poison_wait_ms` (`> 1000ms` / `> 5000ms`).
- **Blocking & Deadlocks:** `blocked_count` (`>= 1` / `>= 5`), `max_block_sec` (`>= 30s` / `>= 120s`), `deadlocks_per_min` (`>= 1` / `>= 5`).
- **Storage & TempDB:** `io_read_stall_ms` / `io_write_stall_ms` (`>= 20ms` / `>= 50ms`), `tempdb_used_pct` (75%/90%).
- **Databases, Backups & PG:** `db_data_free_pct` / `db_log_free_pct` (`< 15%` / `< 5%`), `vlf_count` (500/1000), `backup_full_age_h` (26h/48h), `backup_log_age_m` (30m/60m), `pg_xid_age_pct` (50%/75%), `pg_dead_tuples_pct` (20%/40%).
- **HA/DR, Jobs, Logs & Collector:** `hadr_redo_queue_kb` (50MB/100MB), `hadr_rpo_sec` (60s/300s), `agent_job_p95_ratio` (2.0x/3.0x), `error_log_severity` (17/20), `collector_degraded` (3/10 failures).

### Lifecycle, Baselines & Blackouts
- **Lifecycle:** `(breach >= duration_s)` → `active` ↔ `snoozed` / `acknowledged` → `resolved`.
- **14-day dynamic baselines:** Computed nightly (`02:00 UTC`) per `(target_id, metric, day_of_week, hour_of_day)`. `comparator = 'baseline_sigma'` requires `sample_count >= 12` and applies a minimum noise floor (`sigma >= 1.0`).
- **Blackout windows:** Evaluated in the configured IANA timezone; telemetry continues recording while outbound notifications are muted and alarms are tagged `[suppressed_by_blackout]`.

### Outbound Notification Channels
Dispatched asynchronously via a bounded retry queue (3 attempts, exponential backoff, 10s timeout):
- **SMTP Email** (STARTTLS/TLS, credentials from `secret_env_var`).
- **Slack** (Incoming Webhook JSON).
- **Microsoft Teams** (Adaptive Card JSON).
- **PagerDuty** (Events API v2 trigger/resolve, `routing_key` from `secret_env_var`).
- **Generic Webhook** (HTTPS POST signed with `X-DBVitals-Signature: sha256=<HMAC>` and `X-DBVitals-Timestamp`).

All webhook channels use `security.NewSSRFSafeHTTPClient` (HTTPS-only, DNS-rebinding-safe dialer, disabled redirects, 64 KB response cap).

---

## 2. Health Checks, Reports & FinOps

- **Health Checks (`healthcheck.go`):** Evaluates `security` (including `SEC_TLS_UNSAFE` for `trust-cert-unsafe`, `xp_cmdshell`, `clr enabled`, MSSQL `TRUSTWORTHY` user DBs, `sa` enabled, excess `sysadmin`, weak SQL login policies, unencrypted client connections, expiring certificates, failed-login spikes; PG `ssl=off`, `md5`, remote `pg_hba` `trust`, `PUBLIC` CREATE on `public`, unencrypted remote clients, excess superusers), `config` (MSSQL `cost threshold for parallelism`, `max server memory (MB)`, `MAXDOP`, `AUTO_CLOSE`, `AUTO_CREATE_STATISTICS`/`AUTO_UPDATE_STATISTICS` off, LPIM, Query Store state mismatch, automatic tuning plan regressions; PG `statement_timeout`/`lock_timeout`/`idle_in_transaction_session_timeout`/`temp_file_limit`, `log_autovacuum_min_duration`, `log_lock_waits`, `log_temp_files`, `log_connections`, `log_checkpoints`, `track_io_timing`, `huge_pages`, `shared_buffers` 25% rule & 128 GB ceiling, `effective_cache_size`, `work_mem * max_connections * 2`, `pg_stat_statements` preload & deallocs, `max_connections` & saturation, `checkpoint_completion_target`, multi-DB, non-builtin collation, `json` columns), `storage` (MSSQL `suspect_pages`, error log `823`/`824`/`825` & `CHECKDB` errors, non-`ONLINE` DBs, `PAGE_VERIFY <> CHECKSUM`, `AUTO_SHRINK`, VLF counts, OS volume free space, memory dumps, IFI disabled, identity column exhaustion, TempDB PFS/GAM/SGAM contention; PG `data_checksums`, checksum failures, `wal_compression`, requested checkpoint delta ratio & avg sync time, `max_wal_size`, `pg_buffercache` object crowding, cache hit ratio, `pg_largeobject`, `UNLOGGED` tables, scaling/multi-TB relations), `backups` (MSSQL Full/Log backup ages; PG recency-based WAL archiver failures `< 1h` / `< 24h`), `hadr` (inactive/invalidated slots, retained WAL, `max_slot_wal_keep_size`, async physical standbys, standby WAL receiver & conflicts), `indexing` (missing/unused/duplicate/invalid indexes, MSSQL low `fill_factor`, disabled indexes, large heaps, unindexed FKs, missing PKs, `>= 10` indexes/table, `pg_buffercache` index share, index-to-table ratio), and `maintenance` (MSSQL `LastGoodCheckDbTime` never/7d/14d with AG secondary awareness, stale/`NORECOMPUTE` statistics, paused resumable index rebuilds, SQL Agent stopped, failed Agent/integrity/index-stats jobs, optional Ola `master.dbo.CommandLog` `DBCC_%` and `ALTER_INDEX`/`UPDATE_STATISTICS` errors & coverage; PG autovacuum off, worker saturation & wraparound prevention, XID/MXID wraparound, dead tuples, never-autovacuumed tables, outdated extensions, interactive GUI clients). Covers applicable **Postgres Happiness Hints**, **pgEdge `pg-healthcheck` (G01–G15)**, read-only **Ola Hallengren–aware MSSQL `DatabaseIntegrityCheck` / `IndexOptimize`**, and **DBA Dash / SQLWATCH** read-only checks, producing a weighted **0–100** overall and per-category score using the latest snapshot per config key. Re-run on demand via `POST /api/v1/targets/{id}/health-checks/run`.
- **Reports (`reports.go`):** Generates `capacity`, `executive_summary`, `top_workload`, `availability`, and `health_audit` in `json`, formula-neutralized `csv` attachment, or auto-escaped print-ready `html` (`@media print` CSS for browser-to-PDF).
- **FinOps (`finops.go`):** Uses user-supplied `finops_profiles` to compute 30-day p95 right-sizing status (`over_provisioned`, `right_sized`, `under_provisioned`), proportional query compute `$` attribution, and unused index storage waste.

---

## 3. Built-In Read-Only MCP Server

Disabled by default. Enable via `--mcp-enabled` (loopback HTTP on `--mcp-addr`, default `127.0.0.1:8081`) or `--mcp-stdio` (newline-delimited JSON-RPC 2.0 on stdin/stdout). Non-loopback `--mcp-addr` fails startup.

Exposes **strictly 12 curated read-only tools** (no arbitrary SQL execution tool exists):
1. `list_targets`
2. `get_fleet_health`
3. `get_wait_stats`
4. `get_top_queries`
5. `get_query_store_regressions`
6. `get_blocking_and_deadlocks`
7. `get_memory_and_tempdb`
8. `get_active_alarms`
9. `get_config_and_health_checks`
10. `get_repro_script`
11. `get_finops_summary`
12. `get_collection_health`

Every MCP response is redacted (`--redact-literals`), capped at **64 KB**, rate-limited per tool, and audited in `security_audit_log` and `--audit-log`.
