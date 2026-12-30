# Local Podman Test Databases & Load Simulator

Run isolated, loopback-only **PostgreSQL 17** and **SQL Server 2022** containers with Podman and generate realistic workload telemetry to test `db-vitals` end to end.

> **Security note:** Every credential below is a throwaway loopback-only dev password. Never expose these ports beyond `127.0.0.1` or reuse these passwords outside local testing.

---

## 1. Start Test Databases with Podman

### Option A: `podman run` (Direct, No Compose Needed)

#### PostgreSQL 17 (with `pg_stat_statements`)
```bash
podman run -d --name dbvitals-pg \
  -p 127.0.0.1:15432:5432 \
  -e POSTGRES_DB=dbvitals_test \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=dev_only_postgres_pass \
  -v "$(pwd)/dev/init-postgres.sql:/docker-entrypoint-initdb.d/01-init.sql:ro,Z" \
  docker.io/library/postgres:17-alpine \
  postgres -c shared_preload_libraries=pg_stat_statements -c pg_stat_statements.track=all

# Wait until ready
podman exec dbvitals-pg pg_isready -U postgres -d dbvitals_test
```

#### SQL Server 2022 Express (with Query Store enabled)
```bash
podman run -d --name dbvitals-mssql \
  -p 127.0.0.1:11433:1433 \
  -e ACCEPT_EULA=Y \
  -e MSSQL_PID=Express \
  -e 'MSSQL_SA_PASSWORD=DevOnly!Pass123' \
  -v "$(pwd)/dev/init-mssql.sql:/opt/db-vitals-init/init-mssql.sql:ro,Z" \
  mcr.microsoft.com/mssql/server:2022-CU16-ubuntu-22.04

# Wait ~15-20s for SQL Server startup, then provision dbvitals_test, dbvitals_ro, and dbvitals_sim
podman exec dbvitals-mssql /opt/mssql-tools18/bin/sqlcmd \
  -S 127.0.0.1 -U sa -P 'DevOnly!Pass123' -No \
  -i /opt/db-vitals-init/init-mssql.sql
```

*(Note: the `:ro,Z` mount option works seamlessly on SELinux hosts such as Fedora/RHEL/rootless Podman.)*

### Option B: `podman compose`
```bash
# PostgreSQL only
podman compose -f dev/compose.yml up -d

# PostgreSQL + SQL Server 2022
podman compose -f dev/compose.yml --profile mssql up -d
podman compose -f dev/compose.yml --profile mssql exec mssql \
  /opt/mssql-tools18/bin/sqlcmd -S 127.0.0.1 -U sa -P 'DevOnly!Pass123' -No \
  -i /opt/db-vitals-init/init-mssql.sql
```

---

## 2. Build & Run the Load Simulator (`db-vitals-loadsim`)

`db-vitals-loadsim` lives in [server/cmd/loadsim/](../server/cmd/loadsim/) (completely isolated from `db-vitals-server` so the monitor binary remains strictly read-only). It refuses non-loopback hosts unless `--allow-non-loopback` is explicitly passed.

```bash
cd server
CGO_ENABLED=0 go build -mod=readonly -trimpath -tags purego -ldflags="-s -w" -o ../dist/db-vitals-loadsim ./cmd/loadsim
cd ..
```

### Simulate Load on PostgreSQL
```bash
export LOADSIM_PG_DSN="postgres://dbvitals_sim:dev_only_sim_pass@127.0.0.1:15432/dbvitals_test?sslmode=disable"
./dist/db-vitals-loadsim --engine=postgres --profile=all --workers=6 --deadlocks --reset
```

### Simulate Load on SQL Server
```bash
export LOADSIM_MSSQL_DSN="sqlserver://dbvitals_sim:DevOnly%21SimPass123@127.0.0.1:11433?database=dbvitals_test&encrypt=true&TrustServerCertificate=true"
./dist/db-vitals-loadsim --engine=mssql --profile=all --workers=6 --deadlocks --reset
```

### Available Flags & Profiles
| Flag | Default | Purpose |
| :--- | :--- | :--- |
| `--engine` | *(required)* | `postgres` or `mssql` |
| `--dsn-env` | `LOADSIM_PG_DSN` / `LOADSIM_MSSQL_DSN` | Env var holding the test DB read-write DSN |
| `--profile` | `all` | `all`, `mixed`, `oltp`, `blocking`, `reporting`, or `tempdb` |
| `--workers` | `6` | Concurrent workload goroutines |
| `--duration` | `0` | Run time (e.g. `2m`); `0` runs until `Ctrl+C` |
| `--seed-rows` | `10000` | Initial rows seeded into `sim_orders` |
| `--blocking-every` | `30s` | Interval between simulated lead-blocker incidents |
| `--blocking-hold` | `5s` | How long the lead blocker holds row lock on `id = 1` |
| `--deadlocks` | `false` | Periodically trigger 2-row cross-order deadlocks |
| `--reset` | `false` | Drop and recreate `sim_accounts` / `sim_orders` first |
| `--allow-non-loopback` | `false` | Explicit opt-in for non-loopback test hosts |

What the workload exercises inside `db-vitals`:
- **OLTP (`oltp`):** point lookups, order inserts, account balance updates, old-row deletes → Batch Req/sec, Buffer Hit Ratio, I/O writes, PG dead tuples/autovacuum, SQL redaction verification (synthetic emails & amounts).
- **Reporting (`reporting`):** unindexed `GROUP BY region, status` + range scans → CPU, logical reads, top queries, **Missing Index Advisor** signals (plus an unused index on `payload` for **Unused Index Advisor**).
- **TempDB (`tempdb`):** temporary table creation & sort bursts → TempDB/temp file stats and memory grants.
- **Blocking (`blocking`):** lead blocker holds lock on `sim_accounts.id = 1` while 2 victims wait → `blocking` architecture node, `Lock` waits in 1s ASH, `blocked_count`/`max_block_sec` alarms.
- **Deadlocks (`--deadlocks`):** opposite lock order on `id = 2` and `id = 3` every 45s.

---

## 3. Connect `db-vitals` to the Test Databases

Start `db-vitals-server` with read-only `dbvitals_ro` DSNs:

```bash
mkdir -p .devdata && chmod 700 .devdata
export DB_VITALS_TARGET_PG_DSN="postgres://dbvitals_ro:dev_only_ro_pass@127.0.0.1:15432/dbvitals_test?sslmode=disable"
export DB_VITALS_TARGET_MSSQL_DSN="sqlserver://dbvitals_ro:DevOnly%21RoPass123@127.0.0.1:11433?database=dbvitals_test&encrypt=true&TrustServerCertificate=true"

./dist/db-vitals-server \
  --addr=127.0.0.1:8080 \
  --allowed-origin=http://127.0.0.1:5173 \
  --data-dir=./.devdata
```

In a second terminal, start the frontend:

```bash
npm --prefix web run dev -- --host 127.0.0.1 --port 5173
```

Open `http://127.0.0.1:5173`, go to **Alarms & Admin → Targets & Admin**, and register:
- `local-pg` (`postgres`, `dsn_env_var`: `DB_VITALS_TARGET_PG_DSN`)
- `local-mssql` (`mssql`, `dsn_env_var`: `DB_VITALS_TARGET_MSSQL_DSN`, `tls_mode`: `trust-cert-unsafe` for the container's self-signed certificate — note that `db-vitals` will intentionally display a security banner and Health Check finding for this target!)

---

## 4. Tear Down

```bash
# Direct podman run
podman rm -f dbvitals-pg dbvitals-mssql

# Or podman compose
podman compose -f dev/compose.yml --profile mssql down -v
```
