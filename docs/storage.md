<!-- SPDX-License-Identifier: MPL-2.0 -->

# Storage, Parquet Archives & Retention

`db-vitals` separates **hot operational state (SQLite WAL)** from **cold columnar history (Zstd Parquet)** to deliver fast dashboards, 90-day historical playback, and 14-day dynamic baselining without DuckDB or ClickHouse.

Implementation: [`server/internal/storage/`](../server/internal/storage/).

---

## 1. Hot Storage: SQLite (`<data-dir>/db-vitals.db`)

Opened with `modernc.org/sqlite` (`MaxOpenConns(1)` for deterministic concurrency under `-race`), `0600` file permissions, and:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
```

### Tables
| Group | Table | Purpose |
| --- | --- | --- |
| Inventory & Scheduling | `target_groups` | Logical target groups (`^[a-z0-9-]+$`). |
| | `targets` | Monitored SQL Server & PostgreSQL targets (`dsn_env_var` only, `tls_mode`, opt-in host telemetry + pinned SSH fingerprint). |
| | `collector_schedules` | Per-collector enable flags, intervals, `run_at_hhmm`, spread, and timeouts. |
| | `collector_runs` | Per-collector execution telemetry powering Collection Health (30-day retention). |
| Alerting & Baselines | `alarm_templates` | Reusable fleet threshold templates (`default-all` seeded on startup). |
| | `thresholds` | Per-target metric thresholds (`gt`, `lt`, `baseline_sigma`, hysteresis `duration_s`). |
| | `blackout_windows` | Timezone-aware global/per-target maintenance windows. |
| | `alarms` | Active, snoozed, acknowledged, and resolved alarms with baseline context. |
| | `notification_channels` | SMTP, Slack, Teams, PagerDuty, and HMAC webhook definitions (`secret_env_var` only). |
| | `baselines` | 14-day rolling `(day_of_week, hour_of_day)` stats (`mean`, `stddev`, `p50`, `p95`, `p99`). |
| Telemetry & Intelligence | `snapshots` | Hot 60-minute snapshot window (compacted to Parquet every 15m; `payload_json <= 128 KB`). |
| | `sql_dictionary` | Deduplicated SQL text (`<= 32 KB`, redacted by default, optional AES-256-GCM). |
| | `query_plans` | Captured XML/JSON plans (`<= 2 MB`) and compiled params (redacted, optional AES-256-GCM). |
| | `diagnostic_events` | Deadlocks, blocked process reports, autogrowth, spills, error logs, failovers (`<= 256 KB`, optional AES-256-GCM). |
| | `config_snapshots` | Server/DB config, trace flags, and `pg_settings` with drift tracking (`prev_value`). |
| | `health_checks` | Rule-based best-practices findings and score impacts. |
| | `finops_profiles` | User-supplied SKU, vCores, storage GB, and monthly costs. |
| | `index_cache` | Daily-cached `missing`, `unused`, and `duplicate` index advisor results. |
| Audit | `security_audit_log` | Append-only audit trail mirrored to `--audit-log` JSONL (`max(365, retention_days)`). |

See full DDL in [`server/internal/storage/sqlite.go`](../server/internal/storage/sqlite.go).

---

## 2. Cold Storage: 13 Zstd Parquet Streams

All Parquet writes use `zstd` compression, dictionary/delta encodings, temp-file + `Sync()` + `0600` + atomic rename, strictly confined inside `<data-dir>/history` via Go's `os.Root` (`security.SafeRoot`):
- **Raw hourly:** `<data-dir>/history/<target_id>/<stream>/<YYYY-MM-DD>/<HH>.parquet`
- **Rollup daily (`5m` / `1h`):** `<data-dir>/history/<target_id>/rollups/<stream>/<resolution>/<YYYY-MM-DD>.parquet`

Streams (structs in [`server/internal/storage/models.go`](../server/internal/storage/models.go)):
1. `snapshots` — overview KPIs & bounded `payload_json`
2. `ash` — 1-second Active Session History (7 cross-filterable dimensions)
3. `wait_stats` — delta wait counts/durations with `is_poison` flag
4. `perfmon_counters` — raw counter values & `delta_per_sec`
5. `file_io_stats` — per-file reads/writes/bytes/stalls/sizes
6. `tempdb_stats` — user/internal/version store/unallocated/mixed extents MB
7. `memory_clerks` — clerk page/AWE/virtual MB
8. `memory_grants` — requested/granted/used/wait/DOP/spilled MB
9. `query_stats` — plan cache, procedure stats, Query Store, `pg_stat_statements`
10. `agent_jobs` — running/recent SQL Agent jobs with avg/p95 anomaly flag
11. `hadr_status` — AGs, FCI, Mirroring, Log Shipping, PG replication lag
12. `database_space` — sizes, VLF count, backup ages, PG dead tuples & XID age
13. `host_telemetry` — opt-in host OS / hypervisor metrics

---

## 3. Compaction, Rollups, Baselines & Retention

Implemented in [`server/internal/storage/compaction.go`](../server/internal/storage/compaction.go):
- **ASH ring buffer flush:** Bounded in-memory ring buffer holds at most **10,000 samples/target**, flushed every **10 seconds** to hourly Parquet.
- **Snapshot compaction:** Every **15 minutes**, moves SQLite `snapshots` older than **60 minutes** into hourly Parquet atomically and deletes compacted rows in one transaction.
- **Rollup downsampling:** Hourly job builds `5m` and `1h` daily Parquet rollups for fast 90-day charting (`resolution=raw` queries are capped at **6 hours**).
- **Baseline recalculation:** Nightly at `02:00 UTC`, recomputes 14-day rolling `(day_of_week, hour_of_day)` statistics in `baselines`.
- **Retention pruning (startup + every 6 hours):**
  - `collector_runs`: **30 days**
  - `security_audit_log`: **`max(365, --retention-days)` days** (append-only; no delete API)
  - `diagnostic_events`, `config_snapshots`, `health_checks`, resolved `alarms`, and cold Parquet day/rollup files: **`--retention-days`** (default **90 days**)

---

## 4. Storage Security Guarantees

- `--data-dir` enforced at `0700`; SQLite DB/WAL/SHM, Parquet files, and `--audit-log` enforced at `0600`.
- Zero plaintext secrets persisted (only env var / `*_FILE` names).
- Deterministic `--redact-literals` lexer runs before persistence unless `--unsafe-allow-raw-literals` is passed.
- Optional AES-256-GCM envelope encryption (`--data-key-env`) seals `sql_dictionary.sql_text`, `query_plans.compiled_params_json`, `query_plans.plan_payload`, and `diagnostic_events.detail_json` with random nonces and row-bound AAD (`target_id|table|id`). Parquet cold streams and `snapshots.payload_json` remain unencrypted `0600` files for fast columnar reads; enable OS-level disk/volume encryption (LUKS, BitLocker, or cloud KMS) for full cold-storage encryption at rest.
- Symlink-safe containment via `os.Root` rejects any path traversal or escaping symlink and writes atomically using randomized `O_EXCL` temp files.
