<!-- SPDX-License-Identifier: MPL-2.0 -->

# REST API v1, SSE & Security Engineering

This guide documents `db-vitals`'s security model, hardening controls, append-only audit trail, REST API v1 contract, and token-free SSE protocol.

---

## 1. STRIDE Security Summary & Trust Boundaries

Trust boundaries:
1. **Browser <-> `db-vitals-server`**: HTTPS/TLS 1.2+ AEAD (TLS 1.3 preferred), constant-time bearer auth (`>= 32` bytes) and/or mTLS (when both are configured, `token+mtls` enforces **both** credentials), exact `--allowed-origin` CORS, `Origin`/`Sec-Fetch-Site` CSRF checks, JSON-only mutations (including chunked `Transfer-Encoding`), CSP, HSTS, `nosniff`, COOP/CORP, `Permissions-Policy`.
2. **`db-vitals-server` <-> Target DBs / Host APIs**: Read-only SQL guards (unconditionally overriding DSN `sslmode`, `default_transaction_read_only`, `ApplicationIntent`, `encrypt`, and `TrustServerCertificate`), single pooled MSSQL connection guaranteeing `SET LOCK_TIMEOUT 250`, `verify-full` default TLS, pinned SSH host keys, SSRF-safe dialing for HTTPS host telemetry and SSH, strict per-tier timeouts.
3. **`db-vitals-server` <-> Outbound Webhooks / SMTP**: HTTPS-only webhooks, mandatory TLS/STARTTLS for SMTP (never downgraded to plaintext), RFC 5322 address validation and CRLF stripping, DNS-rebinding-safe SSRF dialer (blocks loopback, unspecified, link-local/metadata including `100.100.100.200/32`, CGNAT `100.64.0.0/10`, and un-allowlisted RFC1918), disabled redirects, 10s timeout, 64 KB response cap, HMAC-SHA256 `X-DBVitals-Signature`.
4. **Local AI Client <-> MCP Server**: Disabled by default; loopback/stdio only; `POST /mcp` rejects `Origin` headers, cross-site `Sec-Fetch-Site`, non-loopback `Host` headers, and non-`application/json` requests, and enforces bearer auth when `--auth-token` / `DB_VITALS_AUTH_TOKEN` is configured; strictly 12 curated read-only tools; redacted, 64 KB-capped, rate-limited, audited.
5. **Process <-> Filesystem (`--data-dir`)**: `0700` dirs, `0600` files, `os.Root` symlink containment with randomized atomic temp files, optional AES-256-GCM envelope encryption.

---

## 2. Key Security Controls

- **Fail-Closed Startup:** Enforced in `config.Validate()` (see [configuration.md](configuration.md) §3).
- **Safe-by-Default Literal Redaction:** `--redact-literals` defaults to `true`, stripping single-quoted (`'...'`, `N'...'`, `E'...'`), dollar-quoted (`$$...$$`), hex (`0x...`), UUID, numeric, SQL comment bodies (`--`, `/* ... */`), Showplan XML (`ParameterCompiledValue`, `ScalarString`, `ConstValue`, `StatementText`), PG JSON plan filter/condition fields, compiled-param, and deadlock `<inputbuf>` literals. Opting out requires `--unsafe-allow-raw-literals`.
- **Automatic Log Redaction:** `security.RedactingHandler` wraps `slog` to scrub DSNs, passwords, `Authorization`/`Cookie` headers, bearer tokens, PEM private keys, and SSE tickets.
- **Token-Free SSE:** Raw `?token=` query strings are strictly rejected (`401`). SSE streams authenticate via single-use 30-second tickets (`POST /api/v1/auth/sse-ticket`), `HttpOnly; Secure; SameSite=Strict` cookies, or mTLS.
- **DoS & Brute-Force Bounds:** Per-IP token bucket (`--rate-limit-rps`, burst `2x`) and bounded auth-failure map (`<= 10,000` entries), auth-failure backoff, `--max-body-bytes` (`413`), strict JSON decoding (`DisallowUnknownFields` + single object), HTTP timeouts (`ReadHeaderTimeout: 5s`, `ReadTimeout: 15s`, `WriteTimeout: 30s` exempting SSE, `IdleTimeout: 60s`), `--max-sse-clients` (`50`), XML depth limit `64` with DTD/XXE rejection.
- **Safe Attachment Exports:** `.sqlplan`, `.xdl`, `.json`, `.csv`, and `.html` report downloads always set `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` (HTML reports also set a strict `sandbox` CSP and `report_type` is validated against an allowlist); CSV exports neutralize leading `=`, `+`, `-`, `@`, `\t`, `\r`, `\n` (including after leading whitespace) with `'`.
- **Append-Only Audit Log:** Simultaneous writes to SQLite `security_audit_log` and `0600` `--audit-log` JSONL for startup posture, auth/CSRF/rate/origin denials, all CRUD mutations, `fetch-plan`, `/repro`, exports, and every MCP tool call.

---

## 3. REST API v1 Route Reference

All routes are served under `/api/v1/` via Go's standard `http.ServeMux` ([`server/internal/api/`](../server/internal/api/)).

### System, Auth, Security, Fleet, Groups & Targets
| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/v1/health` | Unauthenticated liveness probe (`{"status":"ok","version":"1.0.0"}`). |
| `POST` | `/api/v1/auth/sse-ticket` | Issue single-use 30s ticket for SSE `/stream`. |
| `GET` | `/api/v1/security/status` | Active security posture (never returns secrets). |
| `GET` | `/api/v1/security/audit-log` | Read-only audit viewer (`?from=&to=&action=&outcome=&limit=`). |
| `GET` | `/api/v1/fleet` | Fleet heat map (`?group_id=&severity=`). |
| `GET` / `POST` / `DELETE` | `/api/v1/groups`, `/api/v1/groups/{id}` | Target group CRUD. |
| `GET` / `POST` | `/api/v1/targets` | List / register targets (`dsn_env_var` only). |
| `GET` / `PUT` / `DELETE` | `/api/v1/targets/{id}` | Inspect, update, or remove target (`?purge_history=true`). |
| `POST` | `/api/v1/targets/{id}/test` | Read-only connectivity & permission check. |

### Collectors, SSE, History & Playback
| Method | Path | Purpose |
| --- | --- | --- |
| `GET` / `PUT` | `/api/v1/targets/{id}/schedules` | List or batch-update collector schedules (hot-reloads scheduler). |
| `GET` | `/api/v1/targets/{id}/collection-health` | Per-collector run history (`?collector=&limit=`). |
| `POST` | `/api/v1/targets/{id}/collectors/{name}/run` | Trigger immediate read-only collector run. |
| `GET` | `/api/v1/targets/{id}/stream?ticket=...` | Typed SSE stream (15s `: ping` heartbeats). |
| `GET` | `/api/v1/targets/{id}/history` | Hot + cold snapshot history (`?from=&to=&resolution=auto\|raw\|5m\|1h`; `raw <= 6h`). |
| `GET` | `/api/v1/targets/{id}/overview` | Data-flow overview bundle (`snapshot`, 15m `history` sparklines, `top_waits`, `top_files`, `tempdb`, and `observer_impact` attributing CPU/requests/sessions/reads/blocking directly to `db-vitals`). |
| `GET` | `/api/v1/targets/{id}/playback/{ts_ms}` | Synchronized point-in-time state for Incident Playback (`snapshot` with rollup fallback, `history`, `top_waits`, `top_files`, `observer_impact`, `alarms`, `waits`, `file_io`, `tempdb`, `memory_grants`, `sessions`, `running_queries`, `blocking`, `ash_count`). |
| `GET` | `/metrics` | Prometheus `0.0.4` scrape endpoint (same auth/loopback policy as `/api/v1/*`; zero secrets or SQL literals). |

### Activity, Queries, Resources, Ops, Intelligence & Alarms
| Group | Routes |
| --- | --- |
| Activity & Waits | `GET /targets/{id}/ash` (`group_by`, `filter=k:v,...`), `/sessions` (`?ts_ms=&window_s=`), `/sessions/{session_id}/history`, `/blocking`, `/waits`, `/perfmon` |
| Queries & Plans | `GET /targets/{id}/queries`, `/sql/{hash}`, `/sql/{hash}/repro`, `/plans/{plan_id}/download`, `/plans/{plan_id}/insights`, `/plans/diff?a=&b=`; `POST /sql/{hash}/fetch-plan` |
| Resources | `GET /targets/{id}/memory`, `/tempdb`, `/file-io`, `/host` |
| Operations | `GET /targets/{id}/databases`, `/table-growth` (`latest_only`), `/schema-objects` (`diff_only`), `/index-usage` (`aggregate`), `/hadr`, `/jobs`, `/services`, `/error-log`, `/indexes`, `/events`, `/events/{event_id}/export` |
| Intel & FinOps | `GET /targets/{id}/config`, `/health-checks`, `/reports/{type}?format=json\|csv\|html`, `/finops/profile`, `/finops/insights`; `POST /health-checks/run`; `PUT /finops/profile` |
| Alarms & Admin | `GET /alarms`, `POST /alarms/{id}/snooze`, `POST /alarms/{id}/acknowledge`; `GET/PUT /targets/{id}/thresholds`; `GET /targets/{id}/baselines`; CRUD on `/alarm-templates` (+ `POST /{id}/apply`), `/blackouts`, `/notifications` (+ `POST /{id}/test`) |

---

## 4. SSE Event Format

Emits four typed events with `id:` (epoch ms) and JSON `data:`, plus `: ping\n\n` every 15 seconds:
- `snapshot` — live overview KPIs
- `alarm` — alarm state transitions (`active`, `snoozed`, `acknowledged`, `resolved`)
- `collector_status` — `skipped` (cloud platform) or `degraded` (backoff)
- `blocking` — active victim count & max block duration
