# SPDX-License-Identifier: MPL-2.0
# Multi-stage hardened OCI Containerfile for the db-vitals dev Load Simulator + Lit/Signals Web GUI.
# Build from repository root:
#   podman build -f dev/loadsim.Containerfile -t localhost/db-vitals-loadsim:dev .

FROM docker.io/library/golang:1.27 AS go-builder
WORKDIR /src/server
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -tags purego -ldflags="-s -w" -o /out/db-vitals-loadsim ./cmd/loadsim

FROM docker.io/library/node:26-slim AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run check && npm run build:loadsim

FROM gcr.io/distroless/static-debian12:nonroot AS loadsim
USER 65532:65532
COPY --from=go-builder /out/db-vitals-loadsim /usr/local/bin/db-vitals-loadsim
COPY --from=web-builder /src/web/dist-loadsim /srv/loadsim-web
EXPOSE 18080
ENTRYPOINT ["/usr/local/bin/db-vitals-loadsim"]
