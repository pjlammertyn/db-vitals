# Deployment Guide (`db-vitals`)

`db-vitals` ships as a split topology: a pure-Go backend (`db-vitals-server`, `CGO_ENABLED=0`) and a static web frontend (`web/dist/`). All deployment profiles enforce least privilege, read-only filesystems where supported, `0700`/`0600` (or strict NTFS) permissions, and fail-closed startup (`docs/configuration.md`, `docs/api-and-security.md`).

```text
deploy/
├── quadlet/    # Hardened rootless/cap-dropped Podman Quadlet units + Caddyfile
├── systemd/    # Linux systemd service unit + non-secret bootstrap/env examples
└── windows/    # Windows Service installer with strict NTFS ACL hardening
```

## 1. Fail-Closed Remote Checklist

Before exposing `db-vitals-server` on any non-loopback address (`--allow-remote`):
- Provide HTTPS TLS 1.2+ AEAD / TLS 1.3 certificate and key (`--tls-cert`, `--tls-key`).
- Provide authentication: `DB_VITALS_AUTH_TOKEN_FILE` (`>= 32` bytes) and/or `--mtls-ca`.
- Set an exact `--allowed-origin` (never `*`).
- Leave `--redact-literals` at its default (`true`).
- Keep MCP disabled unless needed; `--mcp-addr` rejects non-loopback binds.
- Load all DSNs and secrets strictly from environment variables or `*_FILE` paths — never commit or store plaintext secrets in SQLite or `bootstrap.json`.

## 2. Podman Quadlet (`deploy/quadlet/` + `Containerfile`)

Build both hardened container images:

```bash
podman build --target server -t ghcr.io/org/db-vitals-server:latest -f Containerfile .
podman build --target web    -t ghcr.io/org/db-vitals-web:latest    -f Containerfile .
```

Create Podman secrets (never pass tokens in CLI args):

```bash
openssl rand -base64 32 | podman secret create db_vitals_auth_token -
openssl rand -base64 32 | podman secret create db_vitals_data_key -
```

Prepare `/etc/db-vitals/` (`nginx.conf`, `bootstrap.json`, TLS certs in `/etc/db-vitals/tls/`), copy the Quadlet files, and start:

```bash
sudo cp deploy/quadlet/*.network deploy/quadlet/*.volume deploy/quadlet/*.container /etc/containers/systemd/
sudo cp deploy/quadlet/nginx.conf /etc/db-vitals/nginx.conf
sudo cp deploy/systemd/bootstrap.json.example /etc/db-vitals/bootstrap.json
sudo systemctl daemon-reload
sudo systemctl start db-vitals-server.service db-vitals-web.service
```

Update `connect-src` in `/etc/db-vitals/nginx.conf` and `--allowed-origin` in `db-vitals-server.container` to match your exact frontend origin. (For bare-metal/systemd deployments using Caddy, see `deploy/quadlet/Caddyfile`.)

## 3. Linux Systemd (`deploy/systemd/`)

Build the static backend binary and web bundle:

```bash
cd server && CGO_ENABLED=0 go build -mod=readonly -trimpath -tags purego -ldflags="-s -w" -o ../dist/db-vitals-server ./cmd/server
cd ../web && npm ci --ignore-scripts && npm run build
```

Install binary, service user, hardened directories, and unit:

```bash
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin db-vitals
sudo install -m 0755 dist/db-vitals-server /usr/local/bin/db-vitals-server
sudo install -d -m 0750 -o root -g db-vitals /etc/db-vitals /etc/db-vitals/secrets
sudo install -d -m 0700 -o db-vitals -g db-vitals /var/lib/db-vitals
sudo install -m 0640 -o root -g db-vitals deploy/systemd/bootstrap.json.example /etc/db-vitals/bootstrap.json
sudo install -m 0600 -o root -g db-vitals deploy/systemd/db-vitals-server.env.example /etc/db-vitals/server.env
sudo install -m 0644 deploy/systemd/db-vitals-server.service /etc/systemd/system/db-vitals-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now db-vitals-server.service
```

Serve `web/dist/` as static files via Caddy (`deploy/quadlet/Caddyfile`) or Nginx with the CSP and hardening headers from `docs/api-and-security.md`.

## 4. Windows Service (`deploy/windows/`)

Build `db-vitals-server.exe` (pure Go, `CGO_ENABLED=0`), copy it to `C:\Program Files\DBVitals\bin\db-vitals-server.exe`, and run as Administrator:

```powershell
# Loopback default
.\deploy\windows\install-service.ps1

# Remote HTTPS deployment
.\deploy\windows\install-service.ps1 `
  -Addr "0.0.0.0:8080" `
  -AllowRemote `
  -AllowedOrigin "https://db-vitals.example.com" `
  -TlsCert "C:\ProgramData\DBVitals\config\server.crt" `
  -TlsKey "C:\ProgramData\DBVitals\config\server.key" `
  -ConfigFile "C:\ProgramData\DBVitals\config\bootstrap.json" `
  -DataKeyEnv "DB_VITALS_DATA_KEY"
```

Store secret files inside `C:\ProgramData\DBVitals\secrets` (restricted to `SYSTEM`, `Administrators`, and `NT SERVICE\DBVitalsServer`), configure machine or service environment variables (`DB_VITALS_AUTH_TOKEN_FILE`, `DB_VITALS_DATA_KEY_FILE`, target `*_DSN_FILE`), then start with `Start-Service DBVitalsServer`.

> For local loopback-only PostgreSQL 19 & SQL Server 2025 Express test containers and `db-vitals-loadsim`, see [`dev/README.md`](../dev/README.md).
