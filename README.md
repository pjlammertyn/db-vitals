# db-vitals

Agentless, zero-target-footprint, **security-first**, strictly read-only database performance monitor and diagnostic console for SQL Server (On-Prem/VM, Azure SQL DB/MI, AWS RDS) and PostgreSQL (On-Prem/VM, RDS/Aurora, Cloud SQL, Azure Flexible Server).

## Security-First Design
Security is built into every layer: fail-closed remote startup (TLS + auth/mTLS + exact origin), safe-by-default SQL literal redaction (`--redact-literals=true`), zero-secret persistence (env vars / `*_FILE` only), optional AES-256-GCM encryption at rest, token-free single-use SSE tickets, SSRF-hardened webhooks, pinned SSH host keys, CI-verified read-only SQL & XSS bans, loopback-only audited MCP server, and an append-only security audit trail. See [`docs/api-and-security.md`](./docs/api-and-security.md).

## Key Capabilities
- **Fleet & Operations Monitoring** — Multi-database fleet heat map, 8-panel live visual architecture diagram, alarms with 14-day dynamic baselines, blackout windows, snooze/acknowledgement, fleet templates, outbound notifications, synchronized incident playback, databases/backups, HA/DR & replication, SQL Agent, support services, error log, opt-in agentless host/hypervisor telemetry, health checks, and capacity reports.
- **Deep Performance & Query Diagnostics** — Zero-footprint DMV/XE polling, wait stats & poison-wait detection, Plan Cache & Procedure stats, Query Store trends & regressions, memory clerks/grants/spills, TempDB breakdown, file I/O stats, Perfmon counters, SQL Agent job anomalies, deadlocks & blocked process reports, config drift & trace flags, index advisor, quiet-hours `run_at` scheduling, Collection Health diagnostics, **Copy Repro Script**, FinOps cost/right-sizing insights, and a built-in read-only **MCP server**.
- **Active Session History (ASH)** — 1-second Active Session History sampling with 7-dimensional cross-filtering.

## Documentation

| Guide | Description |
| --- | --- |
| [`docs/architecture.md`](./docs/architecture.md) | Split topology (`db-vitals-server` + static `web/` + dev `loadsim`), safety boundaries, and package layout. |
| [`docs/development.md`](./docs/development.md) | Prerequisites, build/test/race/security gates, embedded `.sql` workflow, and local Podman testing. |
| [`docs/configuration.md`](./docs/configuration.md) | CLI flags, env/`*_FILE` secret resolution, fail-closed startup invariants, and JSON bootstrap config. |
| [`docs/dependencies.md`](./docs/dependencies.md) | Pinned Go and frontend dependencies and supply-chain verification policy. |
| [`docs/storage.md`](./docs/storage.md) | Hot SQLite WAL schema, 13 cold Zstd Parquet streams, compaction, rollups, baselines, and 90-day retention. |
| [`docs/collectors.md`](./docs/collectors.md) | 5-tier read-only collector engine, embedded `.sql` catalog, cloud auto-detection, and opt-in host/VM telemetry. |
| [`docs/api-and-security.md`](./docs/api-and-security.md) | STRIDE threat model, hardening controls, REST API v1 routes, and token-free ticketed SSE contract. |
| [`docs/alerting-and-mcp.md`](./docs/alerting-and-mcp.md) | Alarm catalog, dynamic baselines, notifications, Health Checks, reports, FinOps, and 12-tool read-only MCP server. |
| [`docs/gui.md`](./docs/gui.md) | Light DOM `Lit` + `@lit-labs/signals` architecture, global playback, and 10 diagnostic workspaces. |
| [`docs/operations.md`](./docs/operations.md) | Production deployment profiles, key/secret custody, backups, and audit inspection. |
| [`docs/parity-matrix.md`](./docs/parity-matrix.md) | End-to-end capability traceability matrix and intentional read-only safety boundaries. |

## Deployment & Local Testing
- Production manifests (Podman Quadlet, Linux systemd, Windows Service, hardened `Containerfile`): [`deploy/README.md`](./deploy/README.md).
- Local loopback PostgreSQL 17 & SQL Server 2025 Express Podman containers + realistic load simulator (`db-vitals-loadsim`): [`dev/README.md`](./dev/README.md).
