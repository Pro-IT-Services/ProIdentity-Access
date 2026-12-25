# syntax=docker/dockerfile:1

# Base images are pinned by digest: a tag can be moved to anything. To update,
# take the new digest from the registry and review what changed.
FROM node:22-bookworm-slim@sha256:4b150b48b4116e2a22f2c39cc27025fbf4f153e2078fd3b14d159fdb5c7279da AS ui-builder
WORKDIR /src/webui
COPY webui/package*.json ./
RUN npm ci
COPY webui/ ./
RUN npm run build

# The Go version is the toolchain line of go.mod; the build stops if they differ.
FROM golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0 AS go-builder
WORKDIR /src
ARG TARGETOS=linux
ARG TARGETARCH=amd64
COPY go.mod go.sum ./
RUN want="$(sed -n 's/^toolchain //p' go.mod | tr -d '\r')"; [ -z "$want" ] || [ "$(go env GOVERSION)" = "$want" ] \
  || { echo "ERROR: the Go image doesn't match the toolchain line of go.mod" >&2; exit 1; }
RUN go mod download
COPY . .
COPY --from=ui-builder /src/webui/dist /src/internal/api/ui/dist
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/proidentity ./cmd/server

FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3 AS runtime
RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    ca-certificates \
    iproute2 \
    iptables \
    kmod \
    netcat-openbsd \
    tzdata \
    wireguard-tools \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=go-builder /out/proidentity /app/proidentity
COPY migrations /app/migrations
COPY docker/config.docker.yaml /app/config.yaml
COPY docker/entrypoint.sh /usr/local/bin/proidentity-entrypoint
RUN chmod 0755 /usr/local/bin/proidentity-entrypoint /app/proidentity

# Next to the config file it would be lost with the container. This folder isn't
# made here: without a volume for it, the server doesn't start.
ENV PROIDENTITY_STORAGE_KEY_FILE=/var/lib/proidentity/storage.key

EXPOSE 8080/tcp
EXPOSE 51820-51840/udp

ENTRYPOINT ["proidentity-entrypoint"]
CMD ["/app/config.yaml"]

