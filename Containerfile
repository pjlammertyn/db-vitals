# SPDX-License-Identifier: MPL-2.0
# Multi-stage hardened OCI Containerfile for db-vitals.
# Targets: server (pure-Go CGO_ENABLED=0 distroless nonroot), web (static Caddy SPA)
# Build:
#   podman build --target server -t ghcr.io/org/db-vitals-server:latest -f Containerfile .
#   podman build --target web    -t ghcr.io/org/db-vitals-web:latest    -f Containerfile .

FROM docker.io/library/golang:1.27 AS server-builder
WORKDIR /src/server
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -tags purego -ldflags="-s -w" -o /out/db-vitals-server ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot AS server
USER 65532:65532
COPY --from=server-builder /out/db-vitals-server /usr/local/bin/db-vitals-server
VOLUME ["/var/lib/db-vitals"]
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/db-vitals-server"]

FROM docker.io/library/node:26-slim AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run check && npm run build

FROM docker.io/library/caddy:2-alpine AS web
COPY deploy/quadlet/Caddyfile /etc/caddy/Caddyfile
COPY --from=web-builder /src/web/dist /srv
USER 1000:1000
EXPOSE 8443
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
