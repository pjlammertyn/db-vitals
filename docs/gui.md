<!-- SPDX-License-Identifier: MPL-2.0 -->

# Web GUI Reference (`db-vitals-web`)

The frontend is a static, Light DOM Web Component application built with `lit` and `@lit-labs/signals` (`web/`), requiring zero backend runtime. All templates rely on Lit auto-escaping and pass `web/scripts/check-xss.mjs`.

---

## 1. Reactive Store & Security Hygiene

- **Signals store (`web/src/state/store.ts`):** Holds `activeWorkspace`, `activeGroupId`, `activeTargetId`, `timeRange` (`15m`..`90d` / `custom`), playback signals (`isPlaybackMode`, `playbackTsMs`, `playbackSpeed`), `currentSnapshot`, `activeAlarms`, `thresholds`, `baselines`, `collectionHealth`, `securityStatus`, and the computed `nodeHealth` map driving the 8-panel architecture diagram from real thresholds and active alarms.
- **Token hygiene (`web/src/api/client.ts`):** Bearer tokens live strictly in memory (prompted via `<dialog>`) — never in `localStorage`, `sessionStorage`, or URLs. SSE connects only after exchanging for a single-use 30-second ticket via `POST /api/v1/auth/sse-ticket`.
- **Theming (`web/src/styles/theme.css`):** Declares `color-scheme: light dark`, `light-dark()` tokens with `@media (prefers-color-scheme: dark)` fallbacks, sticky responsive tables (`container-type: inline-size`), border-based active tab underlines, and `@media print` styles.

---

## 2. Global Chrome & Synchronized Playback

- **Persistent security warning banner:** Rendered whenever `securityStatus.redactionEnabled === false` (`--unsafe-allow-raw-literals`) or `securityStatus.unsafeTargetsCount > 0` (`tls_mode = 'trust-cert-unsafe'`).
- **Target & group switcher** with engine/platform badges.
- **Global time-range picker:** `15m`, `1h`, `6h`, `24h`, `7d`, `30d`, `90d`.
- **Active alarm pill** (critical/warning counts) jumping directly to Alarms & Admin.
- **Live / Playback toggle + `<playback-scrubber>`:** Play/pause, `-1m`/`+1m` step, `1x`/`2x`/`5x`/`10x` speed, scrubbing via `GET /api/v1/targets/{id}/playback/{ts_ms}` across every active workspace.

---

## 3. Ten Diagnostic Workspaces

| Workspace | Component | Purpose |
| --- | --- | --- |
| 1. Fleet | `<fleet-heatmap>` | Multi-DB fleet health cards, alarm counts, CPU/Mem/Blocking overview. |
| 2. Overview | `<arch-map>` | 4-column interactive data-flow diagram (`Clients & Locks` → `SQL Engine & CPU` → `Memory & Buffers` → `Storage, Log & TempDB`) with animated directional flow pipes, inline sparklines, radial CPU donut gauge, per-file I/O stall bars, automatic bottleneck spotlight, `db-vitals` self-impact verification strip (CPU %, req/s %, ASH sessions %, logical reads %, blocking count, poll cost), and click-to-drilldown in both Live and Playback modes. |
| 3. Activity & ASH | `<ash-explorer>` | 1s ASH 7-dimension cross-filtering (`wait_category`, `wait_event`, `sql_hash`, `database_name`, `login_name`, `app_name`, `host_name`) + Active Sessions tab. |
| 4. Waits & Perfmon | `<waits-perfmon>` | Wait deltas with poison-wait badges & benign toggle + Perfmon counters. |
| 5. Queries & Plans | `<query-analytics>` | Plan Cache / Procedures / Query Store / `pg_stat_statements`, sorting, regression filter, Fetch Plan, Copy Repro Script, `.sqlplan`/`.json` download. |
| 6. Blocking & Logs | `<events-panel>` | Blocking chains, deadlocks & diagnostic events (`.xdl` export), searchable Error Log. |
| 7. Memory / TempDB / IO | `<resources-panel>` | Memory clerks & grants, TempDB breakdown, file I/O latency, opt-in Host OS / Hypervisor metrics. |
| 8. DBs, HA & Jobs | `<ops-panel>` | Databases (VLF, sizes, PG XID age), HA/DR & replication lag, SQL Agent jobs & anomalies. |
| 9. Health, Config & FinOps | `<audit-finops>` | 0–100 Health Check scorecard & re-run, Config/Trace Flag drift diffs, CSV/print-HTML reports, FinOps insights. |
| 10. Alarms & Admin | `<alarms-admin>` | Alarm snooze/ack, Target CRUD (`dsn_env_var` only), Collection Health table, Security Posture & Audit Log viewer. |
