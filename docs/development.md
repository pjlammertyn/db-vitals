<!-- SPDX-License-Identifier: MPL-2.0 -->

# Development Guide

This guide covers prerequisites, build/test/security commands, VS Code tasks, and local end-to-end testing with Podman containers and `db-vitals-loadsim`.

---

## 1. Prerequisites

| Tool | Version | Notes |
| --- | --- | --- |
| **Go** | `1.27+` | Pure-Go static builds (`CGO_ENABLED=0 -tags purego`). |
| **Node.js & npm** | `Node 22+` | Required for `web/` (Lit 3, TypeScript, Vite). |
| **govulncheck** | Latest | Go vulnerability scanner (`go install golang.org/x/vuln/cmd/govulncheck@latest`). |
| **gosec** | Latest | Go SAST scanner (`go install github.com/securego/gosec/v2/cmd/gosec@latest`). |
| **staticcheck** | Latest | Go static linter (`go install honnef.co/go/tools/cmd/staticcheck@latest`). |
| **Podman or Docker** *(optional)* | Recent | Needed only for local PostgreSQL / SQL Server interop testing. |
| **Varlock** *(optional)* | Latest | Resolves `.env.schema` into gitignored `.env` for `.vscode/launch.json`. |

---

## 2. Build, Test & Security Commands

All commands match `.vscode/tasks.json`:

### Backend (`server/`)
```bash
# Build pure-Go server binary
cd server && CGO_ENABLED=0 go build -mod=readonly -trimpath -tags purego -ldflags="-s -w" -o ../dist/db-vitals-server ./cmd/server

# Build standalone dev/test load simulator (isolated from server binary)
cd server && CGO_ENABLED=0 go build -mod=readonly -trimpath -tags purego -ldflags="-s -w" -o ../dist/db-vitals-loadsim ./cmd/loadsim

# Unit tests & race detector
cd server && CGO_ENABLED=0 go test -mod=readonly -tags purego -count=1 ./...
cd server && go test -mod=readonly -tags purego -race ./...

# Vet & security gates
cd server && CGO_ENABLED=0 go vet -mod=readonly -tags purego ./...
cd server && govulncheck ./... && gosec ./... && staticcheck ./...
```

### Frontend (`web/`)
```bash
npm --prefix web ci --ignore-scripts
npm --prefix web run check     # TypeScript (tsc --noEmit) + scripts/check-xss.mjs
npm --prefix web run build     # Outputs static bundle to web/dist/
npm --prefix web audit --audit-level=high
```

---

## 3. Mandatory Static Quality Gates

- **Read-Only SQL & SSH Host-Key Gate (`server/internal/collectors/readonly_sql_test.go`):**
  - Verifies every collector query lives in `server/internal/collectors/sql/{mssql,postgres}/*.sql` and is embedded via `queries.go` (no inline SQL in `mssql.go`/`postgres.go`).
  - Asserts disk `.sql` files match `embeddedSQLFS` 1:1 and rejects any forbidden verb (`KILL`, `ALTER`, `CREATE`, `DROP`, `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `RECONFIGURE`, `SP_CONFIGURE`, `DBCC FREEPROCCACHE`).
  - Fails if `InsecureIgnoreHostKey` appears anywhere in `server/internal/collectors/`.
- **Frontend XSS & Token Hygiene Gate (`web/scripts/check-xss.mjs`):**
  - Scans `web/src/**/*.{ts,js,html}` and fails on `unsafeHTML`, `innerHTML`, `outerHTML`, `document.write`, `eval(`, `new Function`, `localStorage`, `sessionStorage`, or `?token=`.

---

## 4. Modifying Collector SQL Queries

All target database queries are standalone `.sql` files bundled at compile time with `//go:embed`:
- SQL Server: `server/internal/collectors/sql/mssql/*.sql`
- PostgreSQL: `server/internal/collectors/sql/postgres/*.sql`
- Embed manifest: `server/internal/collectors/queries.go`

When adding or editing a query:
1. Keep it strictly read-only and parameterized (`$1` for PostgreSQL, `@p1` for SQL Server).
2. Add a corresponding `//go:embed` variable in `server/internal/collectors/queries.go`.
3. Re-run `cd server && CGO_ENABLED=0 go test -mod=readonly -tags purego -count=1 ./internal/collectors`.

---

## 5. Local End-to-End Testing with Podman & Load Simulator

See [dev/README.md](../dev/README.md) for complete instructions to:
1. Launch loopback-only **PostgreSQL 17** (`127.0.0.1:15432`) and **SQL Server 2025 Express** (`127.0.0.1:11433`) via `podman run` or `podman compose`.
2. Provision least-privilege `dbvitals_ro` and test-scoped `dbvitals_sim` roles using `init-postgres.sql` and `init-mssql.sql`.
3. Drive realistic OLTP, reporting, TempDB, blocking, and deadlock load via `db-vitals-loadsim`.
4. Connect `db-vitals-server` (`--addr=127.0.0.1:8080`) and the Vite dev server (`npm --prefix web run dev -- --host 127.0.0.1 --port 5173`).

---

## 6. GitHub Actions CI/CD

The repository mirrors a supply-chain-hardened GitHub Actions layout under `.github/`:
- **`.github/workflows/ci-release.yml`** (SHA-pinned actions, least-privilege permissions per job):
  - `web`: `npm ci --ignore-scripts`, `npm run check` (`tsc` + XSS gate), `npm run build`, uploads `db-vitals-web-dist`.
  - `fast`: `gofmt -s`, `go mod verify`, pure-Go static builds (`cmd/server`, `cmd/loadsim`), `go vet`, `go test -count=1 -shuffle=on`, `go test -race -shuffle=on -coverprofile`, and `staticcheck`.
  - `security`: `govulncheck`, `gosec`, `npm audit --audit-level=high`, plus CycloneDX SBOM generation & validation (`sboms/sbom-go-server.cdx.json`, `sboms/sbom-node-web.cdx.json`).
  - `containers` (`main` / `v*` tags / manual dispatch): builds `db-vitals-server` and `db-vitals-web` (from `Containerfile`) plus `db-vitals-loadsim` (from `dev/loadsim.Containerfile`) with Buildx provenance & SBOM, Trivy-scans candidate digests (`CRITICAL,HIGH` fail gate), uploads container SBOMs, promotes scanned digests to release tags on `ghcr.io`, and signs keyless with Cosign.
  - `package` & `publish` (`v*` tags): cross-compiles pure-Go static binaries for `linux/amd64`, `linux/arm64`, `windows/amd64`, `darwin/amd64`, and `darwin/arm64`, packages `db-vitals-web-<tag>.tar.gz`, signs SHA-256 checksums with Cosign, and publishes the GitHub Release.
  - `nightly` (daily cron / manual dispatch): cross-OS matrix (`ubuntu-latest`, `windows-latest`, `macos-latest`) build, test, and `govulncheck`.
- **`.github/workflows/pages.yml`**: deploys the static showcase website under `website/` (including real UI screenshots and lightbox gallery) to GitHub Pages on pushes to `main` touching `website/**`.
- **`.github/dependabot.yml`**: weekly updates for `gomod` (`/server`), `npm` (`/web`), `docker` (`/`, `/.devcontainer`), `docker-compose` (`/dev`), and `github-actions` (`/`).
- **`.github/pull_request_template.md`**: PR checklist covering docs, dependencies, embedded SQL, `AGENTS.md` security invariants, and verification gates.

---

## 7. VS Code Integration

- `.vscode/launch.json` provides **Server: Run (Dev Loopback)**, **Server: Run with MCP (Dev Loopback)**, **Go: Debug Current Package Tests**, **Web: Vite Dev Server**, and the compound **Full Stack (Server + Web Dev)**.
- `.vscode/tasks.json` exposes `dev: prepare data dir` (creates `0700` `.devdata`), `varlock:*`, `go:*`, and `web:*` tasks.
