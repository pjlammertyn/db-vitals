<!-- SPDX-License-Identifier: MPL-2.0 -->

# Capability Traceability Matrix

This matrix maps `db-vitals` `v1.0.0` operational, performance, and security capabilities to documentation, storage, API, and UI components.

---

## 1. Fleet, Operations & Real-Time Diagnostics

| Capability | Status | Docs | Storage | API | UI |
| --- | :---: | :--- | :--- | :--- | :--- |
| Fleet Heat Map | Full | [api-and-security](api-and-security.md), [gui](gui.md) | `snapshots`, `alarms` | `GET /api/v1/fleet` | `<fleet-heatmap>` |
| 8-Panel Live Visual Architecture Diagram | Full | [collectors](collectors.md), [gui](gui.md) | `snapshots` | SSE `snapshot` | `<arch-map>` |
| Incident Playback (Rewind & Scrub) | Full | [storage](storage.md), [gui](gui.md) | Parquet + rollups + ASH | `GET /playback/{ts_ms}`, `GET /history` | `<playback-scrubber>` (time-series load slider), all panels |
| Alarms, Baselines, Blackouts, Snooze/Ack, Templates | Full | [alerting-and-mcp](alerting-and-mcp.md) | `alarms`, `baselines`, `blackout_windows`, `alarm_templates` | `/alarms`, `/baselines`, `/blackouts`, `/alarm-templates` | `<alarms-admin>` |
| Outbound Notifications (SMTP/Slack/Teams/PD/Webhook) | Full | [alerting-and-mcp](alerting-and-mcp.md) | `notification_channels` | `/notifications` | `<alarms-admin>` |
| SQL Activity, Waits, Deadlocks & Blocking Chains | Full | [collectors](collectors.md), [gui](gui.md) | `ash`, `wait_stats`, `diagnostic_events` | `/sessions`, `/waits`, `/blocking`, `/events` | `<ash-explorer>`, `<waits-perfmon>`, `<events-panel>` |
| Memory, TempDB, File I/O & Opt-In Host/VM | Full | [collectors](collectors.md), [gui](gui.md) | `memory_*`, `tempdb_stats`, `file_io_stats`, `host_telemetry` | `/memory`, `/tempdb`, `/file-io`, `/host` | `<resources-panel>` |
| Databases, HA/DR, Agent Jobs & Error Log | Full | [collectors](collectors.md), [gui](gui.md) | `database_space`, `hadr_status`, `agent_jobs`, `diagnostic_events`, `config_snapshots` | `/databases`, `/hadr`, `/jobs`, `/error-log` | `<ops-panel>`, `<events-panel>` |
| Integrity, Index & Stats Monitoring (Read-Only / Ola-Aware) | Full | [collectors](collectors.md), [alerting-and-mcp](alerting-and-mcp.md) | `config_snapshots`, `index_cache`, `diagnostic_events` | `/health-checks`, `/indexes`, `/error-log` | `<audit-finops>`, `<events-panel>` |
| DBA Dash / SQLWATCH Read-Only Checks (Backups, VLFs, Drives, Identity, Security, `system_health` Deadlocks, Plan Insights/Diff, Table Growth, Schema/DDL Drift, Index Usage History, Prometheus `/metrics`) | Full | [collectors](collectors.md), [api-and-security](api-and-security.md), [alerting-and-mcp](alerting-and-mcp.md) | `database_space`, `table_growth`, `index_usage_history`, `config_snapshots`, `diagnostic_events`, `query_plans`, `query_stats`, `wait_stats` | `/health-checks`, `/table-growth`, `/schema-objects`, `/index-usage`, `/metrics`, `/plans/{id}/insights`, `/plans/diff`, `/events` | `<audit-finops>`, `<ops-panel>`, `<query-analytics>`, `<events-panel>` |
| `DBCC CHECKDB` / `ALTER INDEX` / `UPDATE STATISTICS` / Ola Install | Excluded | [architecture](architecture.md), [collectors](collectors.md) | — | — | Read-only zero-footprint boundary |
| Health Checks & Reports (JSON/CSV/HTML-PDF) | Full | [alerting-and-mcp](alerting-and-mcp.md) | `health_checks` | `/health-checks`, `/reports/{type}` | `<audit-finops>` |
| Cloud Auto-Detection (Azure SQL DB/MI, RDS, Cloud SQL) | Full | [collectors](collectors.md) | `targets.platform` | `/collection-health` | `<fleet-heatmap>` |
| Remote *Kill Session* / Write Actions | Excluded | [architecture](architecture.md) | — | — | Read-only safety boundary |

---

## 2. Deep Performance, Query & FinOps Diagnostics

| Capability | Status | Docs | Storage | API | UI |
| --- | :---: | :--- | :--- | :--- | :--- |
| Zero-Footprint Read-Only Architecture | Full | [architecture](architecture.md), [collectors](collectors.md) | Local only | — | — |
| 90-Day Columnar Compressed History | Full | [storage](storage.md) | SQLite + Zstd Parquet | `GET /history` | All views |
| Wait Stats & Poison-Wait Detection | Full | [collectors](collectors.md) | `wait_stats` | `GET /waits` | `<waits-perfmon>` |
| Top Queries, Procedures, Query Store, `pg_stat_statements` | Full | [collectors](collectors.md) | `query_stats` | `GET /queries` | `<query-analytics>` |
| Execution Plan Export & **Copy Repro Script** | Full | [api-and-security](api-and-security.md) | `query_plans`, `sql_dictionary` | `/plans/{id}/download`, `/sql/{hash}/repro` | `<query-analytics>` |
| Memory Clerks, Grants, TempDB, File I/O, Perfmon | Full | [collectors](collectors.md) | Parquet streams | `/memory`, `/tempdb`, `/file-io`, `/perfmon` | `<resources-panel>`, `<waits-perfmon>` |
| Config Drift, Trace Flags, Index Advisor, Quiet-Hours Spread | Full | [collectors](collectors.md), [storage](storage.md) | `config_snapshots`, `index_cache`, `collector_schedules` | `/config`, `/indexes`, `/schedules` | `<audit-finops>`, `<alarms-admin>` |
| Collection Health Diagnostic Tab | Full | [storage](storage.md), [collectors](collectors.md) | `collector_runs` | `GET /collection-health` | `<alarms-admin>` |
| FinOps Right-Sizing, Query Cost & Index Waste | Full | [alerting-and-mcp](alerting-and-mcp.md) | `finops_profiles` | `/finops/*` | `<audit-finops>` |
| Built-In Local Read-Only **MCP Server** (12 Tools) | Full | [alerting-and-mcp](alerting-and-mcp.md) | Local store | `--mcp-enabled` / `--mcp-stdio` | External AI client |

---

## 3. Active Session History & Security-First Capabilities

| Capability | Status | Docs |
| --- | :---: | :--- |
| 1-Second ASH Sampling & 7-Dimension Cross-Filtering | Full | [storage](storage.md), [gui](gui.md) |
| Fail-Closed Remote Startup (TLS + Auth/mTLS + Exact Origin) | Full | [configuration](configuration.md), [api-and-security](api-and-security.md) |
| Safe-by-Default Literal Redaction (`--redact-literals=true`) | Full | [api-and-security](api-and-security.md) |
| Zero-Secret Storage (`ENV`/`*_FILE`), `0700`/`0600`, Opt. AES-256-GCM | Full | [storage](storage.md), [operations](operations.md) |
| Token-Free Ticketed SSE, SSRF-Safe Dialer, Pinned SSH Host Keys | Full | [api-and-security](api-and-security.md), [collectors](collectors.md) |
| CI Read-Only SQL & XSS Gates, `govulncheck`, `gosec`, `staticcheck`, `npm audit` | Full | [development](development.md), [dependencies](dependencies.md) |
