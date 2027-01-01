# Local Podman Sample Databases & Load Simulator Web GUI

Run an isolated, loopback-only simulation stack with **PostgreSQL 19 (Pagila)**, **SQL Server 2025 Express (Northwind)**, and a containerized **Load Simulator with a Lit + `@lit-labs/signals` Web GUI** to tweak database traffic live while testing `db-vitals`.

> **Security note:** Every credential below is a throwaway loopback-only dev password. All published ports bind strictly to `127.0.0.1`. Never reuse these passwords or expose these ports outside local testing.

---

## 1. Quick Start

| Service | Endpoint | Sample Database & Data |
| :--- | :--- | :--- |
| **PostgreSQL 19** (`pg_stat_statements` + `track_io_timing`) | `127.0.0.1:15432` | **`pagila`** — canonical DVD-rental schema (6 languages, 16 categories, 200 actors, 600 customers, 1,000 films, 4,500 inventory, 16,000 rentals, 16,000 payments + unused index `idx_film_unused_special_features`) |
| **SQL Server 2025 Express** (Query Store ON) | `127.0.0.1:11433` | **`Northwind`** — canonical Microsoft schema (8 categories, 29 suppliers, 77 products, 91 customers, 9 employees, 3 shippers, 15,000 orders `10248..25247`, ~30,000 order details + unused index `IX_Orders_UnusedShipName`) |
| **Load Simulator Web GUI** (Lit + `@lit-labs/signals`) | **`http://127.0.0.1:18080`** | Controls both databases live via REST + 1s SSE |

### Option A: `podman compose` (`dev/compose.yml`)

```bash
podman compose -f dev/compose.yml up -d --build

# Check startup status & logs
podman compose -f dev/compose.yml ps
podman compose -f dev/compose.yml logs -f loadsim
```

### Option B: Direct `podman` CLI (No Compose Needed)

```bash
# 1. Create an isolated bridge network so loadsim can reach postgres and mssql by alias
podman network create dbvitals-sim-net

# 2. Start PostgreSQL 19 with Pagila preloaded
podman run -d --name dbvitals-pg \
  --network dbvitals-sim-net --network-alias postgres \
  -p 127.0.0.1:15432:5432 \
  -e POSTGRES_DB=pagila \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=dev_only_postgres_pass \
  -v "$(pwd)/dev/init-postgres.sql:/docker-entrypoint-initdb.d/01-init-roles.sql:ro,Z" \
  -v "$(pwd)/dev/seed-postgres-pagila.sql:/docker-entrypoint-initdb.d/02-pagila.sql:ro,Z" \
  docker.io/library/postgres:19-alpine \
  postgres -c shared_preload_libraries=pg_stat_statements -c pg_stat_statements.track=all -c track_io_timing=on

# Wait until ready over TCP (avoid matching the temporary initdb Unix socket)
podman exec dbvitals-pg pg_isready -h 127.0.0.1 -U postgres -d pagila

# 3. Start SQL Server 2025 Express and preload Northwind
podman run -d --name dbvitals-mssql \
  --network dbvitals-sim-net --network-alias mssql \
  -p 127.0.0.1:11433:1433 \
  -e ACCEPT_EULA=Y \
  -e MSSQL_PID=Express \
  -e 'MSSQL_SA_PASSWORD=DevOnly!Pass123' \
  -v "$(pwd)/dev/init-mssql.sql:/opt/db-vitals-init/init-mssql.sql:ro,Z" \
  -v "$(pwd)/dev/seed-mssql-northwind.sql:/opt/db-vitals-init/seed-mssql-northwind.sql:ro,Z" \
  mcr.microsoft.com/mssql/server:2025-latest

# Wait ~15-20s for SQL Server startup, then create roles & seed Northwind
podman exec dbvitals-mssql /opt/mssql-tools18/bin/sqlcmd \
  -S 127.0.0.1 -U sa -P 'DevOnly!Pass123' -C -b \
  -i /opt/db-vitals-init/init-mssql.sql
podman exec dbvitals-mssql /opt/mssql-tools18/bin/sqlcmd \
  -S 127.0.0.1 -U sa -P 'DevOnly!Pass123' -C -b \
  -i /opt/db-vitals-init/seed-mssql-northwind.sql

# 4. Build and run the hardened Load Simulator Web GUI container
podman build -f dev/loadsim.Containerfile -t localhost/db-vitals-loadsim:dev .
podman run -d --name dbvitals-loadsim \
  --network dbvitals-sim-net \
  -p 127.0.0.1:18080:18080 \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -e LOADSIM_PG_DSN="postgres://dbvitals_sim:dev_only_sim_pass@postgres:5432/pagila?sslmode=disable" \
  -e LOADSIM_MSSQL_DSN="sqlserver://dbvitals_sim:DevOnly%21SimPass123@mssql:1433?database=Northwind&encrypt=true&TrustServerCertificate=true" \
  localhost/db-vitals-loadsim:dev \
  --http-addr=0.0.0.0:18080 \
  --web-dir=/srv/loadsim-web \
  --allowed-hosts=postgres,mssql
```

*(Note: `:ro,Z` handles SELinux relabeling cleanly on Fedora/RHEL/rootless Podman.)*

---

## 2. Using the Load Simulator Web GUI

Open **`http://127.0.0.1:18080`** in your browser. Inspired by **HammerDB (TPC-C)**, **pgbench**, **sysbench**, and **SQLQueryStress**, it lets you independently control **PostgreSQL (`pagila`)** and **SQL Server (`Northwind`)**:

- **Live Presets:** *Idle*, *OLTP Balanced* (TPC-C), *Read-Heavy* (sysbench), *Write Storm* (pgbench), *Reporting & Spills* (TPROC-H), *Contention & Deadlocks* (SQLQueryStress).
- **Concurrency & Pacing:** Live-scaling goroutine connections (`1..64`), think time (`0..2000 ms`), and optional token-bucket QPS cap (`0..1000 ops/s`, `0` = unlimited).
- **Operation Mix (%):** Real-time sliders + stacked distribution bar + one-click *Normalize 100%* for `SELECT`, `INSERT`, `UPDATE`, `DELETE`, multi-table `Reporting`, and `TempDB / work_mem` spills.
  - `DELETE` and **Reset Synthetic Rows** only remove rows created above the preloaded baseline (`rental_id > 16000` in Pagila / `OrderID > 25247` in Northwind), so sample data is never wiped.
- **Fault Injection:** Toggle periodic blocking chains (configurable interval, hold duration, victim count), periodic cross-order deadlock pairs, and slow queries (`pg_sleep` / `WAITFOR DELAY`), plus one-click **Trigger Blocking** and **Trigger Deadlock** buttons.
- **Live Telemetry:** 1s SSE throughput (`ops/s`), Avg/P95 latency, active vs. target connections, error count, 60s SVG sparklines, per-operation counters, and scrubbed event log.

---

## 3. Connect `db-vitals` to the Sample Databases

Start `db-vitals-server` using the least-privilege `dbvitals_ro` accounts (strictly read-only):

```bash
mkdir -p .devdata && chmod 700 .devdata
export DB_VITALS_TARGET_PG_DSN="postgres://dbvitals_ro:dev_only_ro_pass@127.0.0.1:15432/pagila?sslmode=disable"
export DB_VITALS_TARGET_MSSQL_DSN="sqlserver://dbvitals_ro:DevOnly%21RoPass123@127.0.0.1:11433?database=Northwind&encrypt=true&TrustServerCertificate=true"

./dist/db-vitals-server \
  --addr=127.0.0.1:8080 \
  --allowed-origin=http://127.0.0.1:5173 \
  --data-dir=./.devdata
```

In a second terminal, start the `db-vitals` dashboard:

```bash
npm --prefix web run dev -- --host 127.0.0.1 --port 5173
```

Open `http://127.0.0.1:5173`, go to **Alarms & Admin → Targets & Admin**, and register:
- `local-pagila` (`postgres`, `dsn_env_var`: `DB_VITALS_TARGET_PG_DSN`)
- `local-northwind` (`mssql`, `dsn_env_var`: `DB_VITALS_TARGET_MSSQL_DSN`, `tls_mode`: `trust-cert-unsafe` for the container's self-signed certificate — `db-vitals` will intentionally display a security banner and Health Check finding for this target)

---

## 4. Legacy CLI Mode (Optional)

The original single-target CLI mode in `server/cmd/loadsim` remains supported without starting the web server:

```bash
cd server
CGO_ENABLED=0 go build -mod=readonly -trimpath -tags purego -ldflags="-s -w" -o ../dist/db-vitals-loadsim ./cmd/loadsim
cd ..

export LOADSIM_PG_DSN="postgres://dbvitals_sim:dev_only_sim_pass@127.0.0.1:15432/pagila?sslmode=disable"
./dist/db-vitals-loadsim --engine=postgres --profile=all --workers=6 --deadlocks --reset
```

---

## 5. Develop the Load Simulator Web GUI Locally

```bash
# Terminal 1: run loadsim backend on 127.0.0.1:18080
export LOADSIM_PG_DSN="postgres://dbvitals_sim:dev_only_sim_pass@127.0.0.1:15432/pagila?sslmode=disable"
export LOADSIM_MSSQL_DSN="sqlserver://dbvitals_sim:DevOnly%21SimPass123@127.0.0.1:11433?database=Northwind&encrypt=true&TrustServerCertificate=true"
./dist/db-vitals-loadsim --http-addr=127.0.0.1:18080

# Terminal 2: run Vite HMR dev server on http://127.0.0.1:5174 (proxies /api -> 18080)
npm --prefix web run dev:loadsim
```

---

## 6. Tear Down

```bash
# Option A: podman compose
podman compose -f dev/compose.yml down -v

# Option B: direct podman CLI
podman rm -f dbvitals-loadsim dbvitals-pg dbvitals-mssql
podman network rm dbvitals-sim-net
```
