<!-- SPDX-License-Identifier: MPL-2.0 -->

# db-vitals Architecture

This document describes `db-vitals`'s split runtime topology, security and read-only target boundaries, 5-tier collection pipeline, storage lifecycle, and repository package layout.

For local setup and quality gates, see [development.md](development.md). For CLI flags and fail-closed startup rules, see [configuration.md](configuration.md). For deployment options, see [operations.md](operations.md).

---

## 1. System Overview & Split Topology

`db-vitals` separates the hardened pure-Go backend service from the static web dashboard for clean origin and network isolation, keeping zero backend runtime dependencies in the browser tier:

1. **`db-vitals-server`** (`CGO_ENABLED=0 -tags purego`): Pure-Go backend exposing the REST API v1 and ticketed SSE streams (`127.0.0.1:8080` by default), 5-tier read-only collector scheduler with compile-time-embedded `.sql` files, pre-persistence literal redaction lexer, alarm & 14-day baseline engine, SSRF-safe notification dispatcher, Health Check / Report / FinOps engine, SQLite WAL hot store, Zstd Parquet cold archive compactor, append-only audit logger, and optional read-only MCP server (`--mcp-enabled` or `--mcp-stdio`).
2. **`db-vitals-web`** (`web/dist/`): Static decoupled Light DOM `Lit` + `@lit-labs/signals` frontend served via Caddy, Nginx, or any static CDN. Zero backend runtime; communicates with `db-vitals-server` over HTTPS/mTLS with exact CORS and CSP.
3. **`db-vitals-loadsim`** *(dev/test only, isolated binary)*: Standalone pure-Go load simulator (`server/cmd/loadsim/`) kept strictly outside `db-vitals-server` so the monitor binary contains zero write/DDL/DML code. Refuses non-loopback targets by default.

```mermaid
flowchart TB
    subgraph Targets["Monitored Targets (Strictly Read-Only)"]
        MSSQL["SQL Server (On-Prem / Azure SQL DB & MI / RDS)"]
        PG["PostgreSQL 12-17+ (On-Prem / RDS / Cloud SQL / Azure)"]
        HOST["Optional Opt-In Host/VM (Pinned SSH / HTTPS WinRM / vSphere / Hyper-V)"]
    end

    subgraph Server["db-vitals-server (Pure Go, CGO_ENABLED=0, -tags purego)"]
        COLL["5-Tier Collector Engine + Embedded .sql"]
        REDACT["Pre-Persistence Literal Redaction (--redact-literals=true)"]
        ALERT["Alarm Engine, 14-Day Baselines & Blackouts"]
        INTEL["Health Checks, Reports & FinOps"]
        API["REST API v1 + Ticketed SSE + Audit Middleware"]
        MCP["Optional Read-Only MCP Server (stdio / loopback HTTP)"]
        STORE["SQLite WAL (0600, opt. AES-256-GCM) + Zstd Parquet (90d)"]
    end

    subgraph Egress["Outbound Notifications (SSRF-Safe HTTPS)"]
        NOTIF["SMTP / Slack / Teams / PagerDuty / HMAC Webhook"]
    end

    subgraph Client["Static Decoupled Frontend & Local AI"]
        WEB["db-vitals-web (Light DOM Lit + Signals, 10 Workspaces)"]
        AI["Local AI Assistant (MCP stdio / loopback)"]
    end

    MSSQL -->|"ApplicationIntent=ReadOnly, LOCK_TIMEOUT 250"| COLL
    PG -->|"default_transaction_read_only=on"| COLL
    HOST -->|"Opt-in pinned SSH / strict TLS"| COLL
    COLL --> REDACT --> STORE
    STORE --> ALERT --> NOTIF
    STORE --> INTEL
    STORE --> API
    STORE --> MCP
    API <-->|"HTTPS / mTLS / Exact CORS / Ticketed SSE"| WEB
    MCP <-->|"12 Read-Only Tools, Redacted, Audited"| AI
```

---

## 2. Explicit Read-Only Safety Boundary & Non-Goals

- **Strictly read-only on targets:** `db-vitals-server` never executes `KILL`, `ALTER`, `CREATE`, `DROP`, `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `RECONFIGURE`, `sp_configure`, or `DBCC FREEPROCCACHE` against monitored databases. Enforced by a mandatory CI static SQL analyzer (`server/internal/collectors/readonly_sql_test.go`).
- **Zero target database footprint:** Never installs monitoring databases, stored procedures, triggers, SQL Agent jobs, or Extended Event sessions on monitored instances.
- **No heavy analytics or cluster dependencies:** No DuckDB, ClickHouse, Apache Arrow, cgo, Node.js production runtime, multi-tenant enterprise RBAC/SSO, or distributed agent clusters.
- **Security-first, fail-closed posture:** Loopback-only by default; remote binds fail startup without HTTPS + auth/mTLS + exact `--allowed-origin`. See [api-and-security.md](api-and-security.md).

---

## 3. Repository & Package Layout

```text
db-vitals/
├── Containerfile                 # Multi-stage hardened OCI build (server distroless + web Caddy)
├── deploy/
│   ├── quadlet/                  # Hardened Podman Quadlet units + Caddyfile
│   ├── systemd/                  # Linux systemd unit + env/bootstrap examples
│   └── windows/                  # Windows Service installer with strict NTFS ACLs
├── dev/                          # Loopback-only Podman/Docker PG 17 & MSSQL 2025 + loadsim guide
├── docs/                         # Developer, architecture, security, API, storage & ops docs
├── server/
│   ├── cmd/
│   │   ├── server/               # db-vitals-server entrypoint
│   │   └── loadsim/              # Isolated dev/test load simulator (non-loopback refused by default)
│   ├── internal/
│   │   ├── alerting/             # Threshold/baseline evaluation, hysteresis, blackouts, notifier
│   │   ├── api/                  # REST API v1 handlers (ServeMux) & SSE ticket endpoint
│   │   ├── collectors/           # 5-tier scheduler, MSSQL/PG/host drivers, XML/plan parser
│   │   │   └── sql/              # Compile-time-embedded read-only .sql files (mssql/, postgres/)
│   │   ├── config/               # CLI flags, env/*_FILE secret loader, fail-closed validator
│   │   ├── intelligence/         # Rule-based Health Checks, JSON/CSV/HTML reports, FinOps
│   │   ├── mcp/                  # Curated 12-tool read-only MCP server (stdio & loopback HTTP)
│   │   ├── security/             # SafeRoot, redaction lexer, AES-256-GCM, SSRF dialer, HTTP mw
│   │   ├── sse/                  # Thread-safe SSE hub (15s pings, max-clients cap)
│   │   └── storage/              # SQLite WAL, audit JSONL+SQLite, Zstd Parquet, compactor
│   ├── go.mod
│   └── go.sum
├── web/
│   ├── scripts/check-xss.mjs     # Static XSS & browser-storage hygiene gate
│   ├── src/
│   │   ├── api/client.ts         # In-memory token + ticketed SSE EventSource client
│   │   ├── components/           # Light DOM Lit components (app shell, scrubber, 10 workspaces)
│   │   ├── state/                # @lit-labs/signals reactive store & computed nodeHealth
│   │   └── styles/theme.css      # Light/dark CSS tokens, sticky responsive tables, print styles
│   ├── package.json
│   └── package-lock.json
├── .devcontainer/                # Rootless, cap-dropped Go + Node AI dev container
├── .env.schema                   # Varlock @env-spec schema (no plaintext secrets)
├── .vscode/                      # Launch configs, tasks, extensions, MCP config
└── README.md
```
