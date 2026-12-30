## Summary
<!-- What does this PR change and which capability or doc section does it implement? -->

## Documentation & Dependencies
- [ ] Documentation updated under `docs/` in the same PR if behavior, collectors, storage, or API changed
- [ ] `docs/dependencies.md` updated if any Go or npm dependency was added/upgraded
- [ ] Any new/edited collector SQL lives under `server/internal/collectors/sql/` and is embedded in `server/internal/collectors/queries.go`

## Security Note
<!-- Verify non-negotiable invariants from AGENTS.md -->
- [ ] Strictly read-only on target DBs (no DML/DDL/`KILL`/`RECONFIGURE`/`sp_configure`/`DBCC FREEPROCCACHE`)
- [ ] Zero target footprint (no monitoring DBs, procs, triggers, jobs, or XE sessions installed on targets)
- [ ] Fail-closed startup posture preserved (HTTPS + auth/mTLS + exact `--allowed-origin` for non-loopback; loopback-only MCP)
- [ ] `--redact-literals` defaults to `true` across persisted SQL/plans/deadlocks/repro/MCP
- [ ] Zero plaintext secrets in SQLite, Parquet, config files, logs, or API/MCP responses
- [ ] Token-free SSE (no `?token=` query strings) and Lit auto-escaping only (no XSS sinks)

## Definition of Done
- [ ] `gofmt -s -l server/` is empty
- [ ] `CGO_ENABLED=0 -tags purego` build succeeds (`./cmd/server` and `./cmd/loadsim`)
- [ ] `go test -count=1 -shuffle=on ./...` and `go test -race -shuffle=on ./...` pass
- [ ] `go vet`, `staticcheck`, `govulncheck`, and `gosec` are clean
- [ ] `npm --prefix web run check`, `npm --prefix web run build`, and `npm --prefix web audit --audit-level=high` pass
