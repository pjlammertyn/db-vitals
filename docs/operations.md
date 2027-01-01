<!-- SPDX-License-Identifier: MPL-2.0 -->

# Operations, Deployment & Hardening Guide

For complete deployment manifests and step-by-step commands, see [`deploy/README.md`](../deploy/README.md) and [`Containerfile`](../Containerfile).

---

## 1. Deployment Profiles

| Profile | Manifests | Key Hardening |
| --- | --- | --- |
| **Podman Quadlet** | [`deploy/quadlet/`](../deploy/quadlet/) | Non-root `65532:65532` distroless server, `ReadOnly=true`, `DropCapability=ALL`, `NoNewPrivileges=true`, Podman `Secret=` mounted to `*_FILE`. |
| **Linux systemd** | [`deploy/systemd/`](../deploy/systemd/) | Dedicated `db-vitals` user, `StateDirectoryMode=0700`, `UMask=0077`, `ProtectSystem=strict`, `PrivateTmp=true`, `NoNewPrivileges=yes`, `0600` `EnvironmentFile`. |
| **Windows Service** | [`deploy/windows/install-service.ps1`](../deploy/windows/install-service.ps1) | `NT SERVICE\DBVitalsServer` account, `icacls` strict NTFS ACLs (`SYSTEM`, `Administrators`, service account only), fail-closed `-AllowRemote` checks, automatic restart recovery. |
| **Local Dev Stack** | [`dev/`](../dev/) | Loopback-only PostgreSQL 17 & SQL Server 2025 Express + isolated `db-vitals-loadsim` load simulator. |

---

## 2. Secret & Key Custody

- Keep `DB_VITALS_AUTH_TOKEN_FILE`, `DB_VITALS_DATA_KEY_FILE`, target `*_DSN_FILE`, and notification secrets outside `--data-dir` (mode `0400`/`0600`).
- Never pass bearer tokens or DSNs in CLI flags or `bootstrap.json`.
- If using `--data-key-env=DB_VITALS_DATA_KEY`, store the 32-byte key in a separate secret vault/backup from `--data-dir`; encrypted columns cannot be recovered without it.

---

## 3. Backups, Retention & Audit Inspection

- **Hot SQLite & cold Parquet:** Back up `<data-dir>/db-vitals.db` (using SQLite online backup or while stopped), `<data-dir>/history/`, and `<data-dir>/audit.jsonl` with `0700`/`0600` permissions.
- **Automatic pruning:** Runs on startup and every 6 hours (`collector_runs`: 30d; `security_audit_log`: `max(365, --retention-days)`; operational events & Parquet: `--retention-days`, default 90d).
- **Audit inspection:** Query via `GET /api/v1/security/audit-log` (no delete/mutate endpoint exists) or inspect `<data-dir>/audit.jsonl` directly.
- **Startup posture verification:** Check `GET /api/v1/security/status` after every deploy to confirm `redactionEnabled: true`, `tlsActive: true`, `authMode`, `encryptionAtRest`, and `unsafeTargetsCount: 0`.
