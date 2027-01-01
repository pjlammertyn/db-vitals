<!-- SPDX-License-Identifier: MPL-2.0 -->

# Dependencies & Supply Chain

`db-vitals` follows a minimal, pure-Go, zero-cgo dependency policy with pinned lockfiles (`server/go.sum` and `web/package-lock.json`).

---

## 1. Direct Go Modules (`server/go.mod`)

| Module | Version | Purpose |
| --- | --- | --- |
| `modernc.org/sqlite` | `v1.64.0` | Pure-Go SQLite (`CGO_ENABLED=0`) for hot operational state, configuration, alarms, baselines, audit log, and collector health. |
| `github.com/parquet-go/parquet-go` | `v0.34.2` | Pure-Go Parquet reader/writer (`-tags purego`) with Zstd compression and dict/delta encodings for cold history & rollups. |
| `github.com/microsoft/go-mssqldb` | `v1.12.0` | SQL Server read-only collector driver (On-Prem, Azure SQL DB/MI, AWS RDS) and `loadsim` test driver. |
| `github.com/jackc/pgx/v5` | `v5.14.1` | PostgreSQL read-only collector driver (PG 12–17+, RDS/Aurora, Cloud SQL, Azure Flexible) and `loadsim` test driver. |
| `golang.org/x/crypto` | `v0.62.0` | Opt-in `linux_ssh` host telemetry client with mandatory SHA-256 host-key pinning. |
| `github.com/BurntSushi/toml` | `v1.6.0` | Pure-Go zero-dependency TOML parser for `--config-file` bootstrap configs. |

All other subsystems (HTTP server, TLS/mTLS, AES-256-GCM, HMAC-SHA256, SMTP, XML/JSON/CSV, structured logging, embed) use the Go `1.27` standard library. Windows WinRM, VMware vSphere REST, and Hyper-V opt-in telemetry use `net/http` + `crypto/tls` with no vendor SDKs.

---

## 2. Frontend Packages (`web/package.json`)

| Package | Version Range | Kind | Purpose |
| --- | --- | --- | --- |
| `lit` | `^3.2.1` | runtime | Light DOM Web Components with auto-escaped tagged template literals (XSS defense). |
| `@lit-labs/signals` | `^0.3.0` | runtime | Fine-grained reactive state management across all 10 workspaces and playback. |
| `vite` | `^8.4.6` | dev | Bundles ES modules into static assets (`web/dist/`). |
| `typescript` | `^7.1.2` | dev | Strict static type checking (`tsc --noEmit`). |

---

## 3. Supply-Chain Verification Gates

- Reproducible pure-Go builds: `CGO_ENABLED=0 go build -mod=readonly -trimpath -tags purego -ldflags="-s -w"`.
- Zero reachable Go vulnerabilities: `cd server && govulncheck ./...`.
- Zero SAST/lint issues: `cd server && gosec ./... && staticcheck ./...`.
- Safe frontend install & audit: `npm --prefix web ci --ignore-scripts && npm --prefix web audit --audit-level=high`.
- Committed lockfiles: `server/go.sum` and `web/package-lock.json`.
