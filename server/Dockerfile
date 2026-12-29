# Base images are pinned by digest: a tag can be moved to anything. To update,
# take the new digest from the registry and review what changed.

# Where the program comes from. go-builder makes it from this source. "release" takes the one of a
# release, whose signature install-release.sh has checked: then nothing but the last stage is built.
ARG PROIDENTITY_PROGRAM=go-builder
FROM node:22-bookworm-slim@sha256:4b150b48b4116e2a22f2c39cc27025fbf4f153e2078fd3b14d159fdb5c7279da AS ui-builder
WORKDIR /src/webui
COPY webui/package*.json ./
RUN npm ci
COPY webui/ ./
# With remote management, like GO_TAGS below. It is in every release, switched off until an admin switches it on.
ARG PROIDENTITY_REMOTE=1
RUN PROIDENTITY_REMOTE="$PROIDENTITY_REMOTE" npm run build

# The Go version is the toolchain line of go.mod; the build stops if they differ.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS go-builder
WORKDIR /src
# Docker fills these in. With a value here, an arm64 machine got a program for amd64.
ARG TARGETOS
ARG TARGETARCH
# Where the app installers are, see tools/installers. Another place only for tests.
ARG PROIDENTITY_RELEASE_BASE=https://github.com/Pro-IT-Services/ProIdentity-Access/releases/download
ARG GO_TAGS=remote
COPY go.mod go.sum ./
RUN want="$(sed -n 's/^toolchain //p' go.mod | tr -d '\r')"; [ -z "$want" ] || [ "$(go env GOVERSION)" = "$want" ] \
  || { echo "ERROR: the Go image doesn't match the toolchain line of go.mod" >&2; exit 1; }
# All of it before the packages: go.mod may point to a folder of this source.
COPY . .
RUN go mod download
COPY --from=ui-builder /src/webui/dist /src/internal/api/ui/dist
RUN mkdir -p agents && { [ -z "$GO_TAGS" ] || go env -w GOFLAGS="-tags=$GO_TAGS"; }
RUN go run ./tools/installers -base "$PROIDENTITY_RELEASE_BASE"
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/proidentity ./cmd/server

FROM scratch AS release
COPY bin/proidentity /out/proidentity
COPY agents /src/agents

FROM ${PROIDENTITY_PROGRAM} AS program

FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3 AS runtime
# It has the number of the release. So each one gets the newest packages, and not those of an earlier build.
COPY install-release.sh LICENSE THIRD-PARTY-NOTICES.txt /usr/share/doc/proidentity/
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

ARG GO_TAGS=remote
RUN case ",$GO_TAGS," in *,remote,*) \
    for a in relay:64102 tunnel:64103; do \
      useradd --uid "${a#*:}" --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "proidentity-${a%:*}" || exit 1; \
    done ;; esac

WORKDIR /app
COPY --from=program /out/proidentity /app/proidentity
COPY --from=program /src/agents /app/agents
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

