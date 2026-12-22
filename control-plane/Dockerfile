# syntax=docker/dockerfile:1.7
#
# Build from this directory (or use ../docker-compose.yml from the suite root):
#
#   docker build -t llm-control-plane ./control-plane
#
# The binary is static (CGO disabled, pure-Go SQLite driver), so the runtime
# stage is a small Alpine image with a shell-less app user and no toolchain.

# Builder version must satisfy the `go` directive in go.mod (currently 1.26.0,
# required by modernc.org/sqlite). Bump both together.
FROM golang:1.26-alpine AS build

WORKDIR /src

# Dependency layer: manifests first, so source edits do not re-download modules.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/control-plane ./cmd/control-plane

FROM alpine:3.22

# ca-certificates: outbound TLS if the mirror is ever pointed at an HTTPS SIEM.
# busybox wget (already in Alpine) backs the HEALTHCHECK.
RUN apk add --no-cache ca-certificates \
    && addgroup --system --gid 10001 control-plane \
    && adduser --system --uid 10001 --ingroup control-plane --home /app --shell /sbin/nologin control-plane \
    && mkdir -p /data \
    && chown 10001:10001 /data

COPY --from=build /out/control-plane /usr/local/bin/control-plane

USER 10001:10001
WORKDIR /app

# /data is the only writable path (SQLite database + JSONL archive). The
# named volume in docker-compose.yml inherits this directory's ownership.
ENV CONTROL_PLANE_ADDR=:8090 \
    CONTROL_PLANE_DB=/data/control-plane.db \
    CONTROL_PLANE_JSONL=/data/events.jsonl

EXPOSE 8090

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8090/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/control-plane"]
