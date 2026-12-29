#!/usr/bin/env bash
# Builds and starts the Docker server from the public repository, as a customer does it.
# release.ps1 check-public runs it when a release is public:
#
#   public-docker.sh ADDRESS TAG [BASE TAGS]
#
# BASE and TAGS are only for releases with test keys, from a stand-in for GitHub. It needs
# root and Docker, and only a machine that is set back afterwards.
set -eu

work="/srv/public"
[ -z "${3:-}" ] || export PROIDENTITY_RELEASE_BASE="$3"
rm -rf "$work"
git clone -q "$1" "$work"
git -C "$work" checkout -q "$2"
if [ -n "${4:-}" ]; then
  sed -i "s|^WORKDIR /src\r*\$|&\nENV GOFLAGS=-tags=$4|" "$work/server/Dockerfile"
fi
"$work/server/docker/host-prep.sh" >/dev/null 2>&1
"$work/server/docker/up.sh"
for _ in $(seq 1 60); do
  if curl -fsS -o /dev/null http://127.0.0.1:8080/api/v1/info 2>/dev/null; then
    docker exec proidentity-server /app/proidentity release-check --version | grep -x "Version: ${2#v}"
    exit
  fi
  sleep 1
done
echo "ERROR: the server doesn't answer." >&2
exit 1
