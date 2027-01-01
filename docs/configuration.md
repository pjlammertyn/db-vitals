<!-- SPDX-License-Identifier: MPL-2.0 -->

# Configuration Reference

All CLI flags, environment variables, `*_FILE` secret resolution rules, fail-closed startup invariants, and bootstrap TOML/JSON config format for `db-vitals-server` and `db-vitals-loadsim` are implemented in [`server/internal/config/config.go`](../server/internal/config/config.go).

---

## 1. `db-vitals-server` CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--addr` | `"127.0.0.1:8080"` | HTTP/HTTPS bind address. Non-loopback requires `--allow-remote`. |
| `--allowed-origin` | `""` | Exact frontend origin allowed for CORS (never `*`; required with `--allow-remote`). |
| `--data-dir` | `"./data"` | Directory for SQLite DB and Parquet history (enforced `0700`). |
| `--audit-log` | `"<data-dir>/audit.jsonl"` | Append-only JSONL security audit log path (enforced `0600`). |
| `--data-key-env` | `""` | Env var name holding a 32-byte key (raw or base64) for AES-256-GCM at-rest encryption (e.g. `DB_VITALS_DATA_KEY`). |
| `--config-file` | `""` | Optional non-secret TOML (`.toml`) or JSON (`.json`) bootstrap file for groups, targets, and schedules. |
| `--retention-days` | `90` | Days to retain Parquet history, rollups, and operational events (`1..3650`). |
| `--allow-remote` | `false` | Permit non-loopback bind (requires TLS + auth/mTLS + exact `--allowed-origin`). |
| `--auth-token` | `""` | Bearer token `>= 32` bytes. Prefer `DB_VITALS_AUTH_TOKEN` or `DB_VITALS_AUTH_TOKEN_FILE`. |
| `--tls-cert` | `""` | Path to TLS server certificate PEM (TLS 1.2+ AEAD / TLS 1.3; required with `--allow-remote`). |
| `--tls-key` | `""` | Path to TLS server private key PEM (must be paired with `--tls-cert`). |
| `--mtls-ca` | `""` | Path to CA PEM for mutual TLS client certificate verification. |
| `--rate-limit-rps` | `20` | Per-IP API token-bucket rate limit requests/sec (burst = `2 * rps`). |
| `--max-body-bytes` | `1048576` | Maximum HTTP request body size in bytes (`1 MB`, min `1024`). |
| `--max-sse-clients` | `50` | Maximum concurrent SSE client streams. |
| `--webhook-allowlist` | `""` | Comma-separated CIDRs/IPs/hosts permitted for internal RFC1918 webhooks. |
| `--redact-literals` | `true` | Strip string/numeric/hex/UUID/param literals across SQL, plans, repro, deadlocks & MCP. |
| `--unsafe-allow-raw-literals` | `false` | Explicit opt-out to disable literal redaction (logs warning, audits, shows UI banner). |
| `--mcp-enabled` | `false` | Enable built-in read-only MCP server over loopback HTTP (`--mcp-addr`). |
| `--mcp-addr` | `"127.0.0.1:8081"` | Loopback bind address for MCP HTTP (non-loopback rejected). |
| `--mcp-stdio` | `false` | Run built-in read-only MCP server over stdio (mutually exclusive with `--mcp-enabled`). |
| `--log-level` | `"info"` | Structured JSON log level: `debug` \| `info` \| `warn` \| `error`. |

---

## 2. Secret Resolution (`ENV` and `*_FILE`)

Every secret field stores only an environment variable name — never a plaintext secret — and references are restricted to non-overlapping prefixes to prevent arbitrary env-var / `*_FILE` exfiltration:
- `DB_VITALS_AUTH_TOKEN` / `DB_VITALS_AUTH_TOKEN_FILE` (server auth; avoid `--auth-token` CLI flag in production as it is visible in process arguments)
- `DB_VITALS_DATA_KEY` / `DB_VITALS_DATA_KEY_FILE` (AES-256-GCM key)
- `targets.dsn_env_var` — must match `DB_VITALS_TARGET_*` (checks `<NAME>`, then `<NAME>_FILE`)
- `targets.host_cred_env_var` — must match `DB_VITALS_HOST_*` (checks `<NAME>`, then `<NAME>_FILE`)
- `notification_channels.secret_env_var` — must match `DB_VITALS_NOTIFY_*` (checks `<NAME>`, then `<NAME>_FILE`)

Reserved names (`DB_VITALS_AUTH_TOKEN`, `DB_VITALS_DATA_KEY`) and names ending in `_FILE` are rejected. Every `*_FILE` secret file must be a regular file (symlinks rejected) with permissions `0600` or stricter (`mode & 0o077 == 0`). Trailing `\r\n` characters are trimmed automatically from `*_FILE` secret files (compatible with Docker/Podman/Kubernetes/systemd secrets).

---

## 3. Fail-Closed Startup Invariants

`db-vitals-server` refuses to start (exit code `1`) if any invariant fails:
- Non-loopback `--addr` without `--allow-remote`.
- `--allow-remote` missing `--tls-cert`/`--tls-key`, missing auth (`--auth-token`/`DB_VITALS_AUTH_TOKEN` `>= 32` bytes **or** `--mtls-ca`), or missing exact `--allowed-origin`.
- `--allowed-origin` set to `*` or containing wildcards, paths, userinfo, query, or fragments.
- `--auth-token` provided with length `< 32` bytes.
- `--mcp-enabled` with a non-loopback `--mcp-addr`, or combined with `--mcp-stdio`.
- Existing `--data-dir` with group or world access bits (`mode & 0o077 != 0`).
- `--data-key-env` set but empty or not exactly 32 raw bytes / base64 encoding 32 bytes.
- `--redact-literals=false` without `--unsafe-allow-raw-literals`, or `--redact-literals=true` combined with `--unsafe-allow-raw-literals`.
- `--config-file` containing forbidden secret keys (`password`, `dsn`, `secret`, `auth_token`, `private_key`), unknown TOML/JSON fields, or invalid target/group fields (`dsn_env_var` prefix, engine, `tls_mode`, `platform`, `poll_interval_s`).

---

## 4. Non-Secret Bootstrap Config (`--config-file`)

Pass `--config-file /etc/db-vitals/bootstrap.toml` (TOML, recommended) or a legacy `.json` file to seed groups, targets, and schedules idempotently on startup (see [dev/targets.toml](../dev/targets.toml), [deploy/systemd/bootstrap.toml.example](../deploy/systemd/bootstrap.toml.example), and [deploy/systemd/bootstrap.json.example](../deploy/systemd/bootstrap.json.example)):

```toml
[[groups]]
id = "prod"
name = "Production"
description = "Monitored production DBs"

[[targets]]
id = "prod-pg-01"
group_id = "prod"
name = "Prod PostgreSQL Primary"
engine = "postgres"
platform = "onprem"
dsn_env_var = "DB_VITALS_TARGET_PG_DSN"
tls_mode = "verify-full"
host_telemetry_kind = "none"
poll_interval_s = 5
enabled = true

[[targets]]
id = "prod-mssql-01"
group_id = "prod"
name = "Prod SQL Server Primary"
engine = "mssql"
platform = "onprem"
dsn_env_var = "DB_VITALS_TARGET_MSSQL_DSN"
tls_mode = "verify-full"
host_telemetry_kind = "none"
poll_interval_s = 5
enabled = true
```

JSON files with the same schema remain supported for backwards compatibility. TOML files are detected by the `.toml` extension; comments mentioning words like `password` or `dsn` are ignored, while parsed secret keys and unknown fields fail closed.

---

## 5. `db-vitals-loadsim` CLI Flags (Dev/Test Only)

| Flag | Default | Description |
| --- | --- | --- |
| `--engine` | *(required)* | Target test database engine: `postgres` \| `mssql`. |
| `--dsn-env` | `LOADSIM_PG_DSN` / `LOADSIM_MSSQL_DSN` | Env var holding read-write test DSN. |
| `--profile` | `"all"` | Workload profile: `all` \| `mixed` \| `oltp` \| `blocking` \| `reporting` \| `tempdb`. |
| `--workers` | `6` | Concurrent workload goroutines (`1..64`). |
| `--duration` | `0` | Run duration (e.g. `2m`); `0` runs until `SIGINT`/`SIGTERM`. |
| `--seed-rows` | `10000` | Initial rows seeded into `sim_orders`. |
| `--blocking-every` | `30s` | Interval between simulated lead-blocker incidents. |
| `--blocking-hold` | `5s` | Lock hold duration on `sim_accounts.id = 1`. |
| `--deadlocks` | `false` | Enable periodic 2-row cross-order deadlock simulation. |
| `--reset` | `false` | Drop and recreate `sim_accounts` / `sim_orders` before seeding. |
| `--allow-non-loopback` | `false` | Explicit override to target a non-loopback host. |
