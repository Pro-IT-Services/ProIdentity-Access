#!/usr/bin/env bash
# Builds and starts the Docker server from the exported source of a release, before it is
# public, against a stand-in for GitHub, and then installs it from the signed package, as
# customers do. release.ps1 verify runs it (check K10):
#
#   finished-docker.sh FILES SOURCE [TAGS]
#
# FILES are all files of the release, SOURCE is the public source as an archive. TAGS are
# build tags, for a release with test keys. It needs root and Docker, and only a machine
# that is set back afterwards.
set -u

files="$(realpath "$1")"
source="$(realpath "$2")"
tags="${3:-}"
version="$(basename "$files"/ProIdentity-Access-Server-*-linux-amd64.release.txt -linux-amd64.release.txt)"
version="${version#ProIdentity-Access-Server-}"
work="/srv/docker"
passed=0
failed=0
out="$work/out"
mkdir -p "$work/base" "$work/source"
tar -xf "$source" -C "$work/source"
docker="$work/source/server/docker"
if [ -n "$tags" ]; then
  sed -i "s|^WORKDIR /src\r*\$|&\nENV GOFLAGS=-tags=$tags|" "$work/source/server/Dockerfile"
fi
(cd "$work/base" && exec python3 -m http.server 8000 >"$work/web.log" 2>&1) &
trap 'kill $!' EXIT
# The address of this machine as a container sees it while an image is built.
gateway="$(docker network inspect bridge -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}')"

offer() {
  rm -rf "$work/base/"*
  cp -r "$files" "$work/base/v$version"
}
up() {
  PROIDENTITY_RELEASE_BASE="http://$gateway:8000" "$docker/up.sh" > "$out" 2>&1
  code=$?
}
says() { tr '\n' ' ' < "$out" | grep -Eq -- "$1"; }
no_image() { [ -z "$(docker images -q proidentity/server:local)" ]; }
answers() {
  for _ in $(seq 1 60); do
    curl -fsS -o /dev/null http://127.0.0.1:8080/api/v1/info 2>/dev/null && return 0
    sleep 1
  done
  return 1
}
is() {
  what="$1"
  shift
  if "$@"; then
    passed=$((passed + 1))
    echo "ok    $what"
  else
    failed=$((failed + 1))
    echo "FAIL  $what"
    tail -n 25 "$out" | sed 's/^/        /'
  fi
}

"$docker/host-prep.sh" >/dev/null 2>&1
echo "== $(. /etc/os-release; echo "$PRETTY_NAME"), $(docker --version), version $version"
sleep 1

# The first one of them is always there: every feed names the Windows app.
msi="$(basename "$(ls "$files"/*.msi | tail -n 1)")"
offer
rm "$work/base/v$version/$msi"
up
is "an installer is missing at the release: no image" eval '[ "$code" != 0 ] && no_image && says "$msi isn.t at .*Nothing was built"'
offer
printf 'x' | dd of="$work/base/v$version/$msi" bs=1 seek=100 conv=notrunc 2>/dev/null
up
is "an installer was changed there: no image" eval '[ "$code" != 0 ] && no_image && says "$msi from .*size or checksum"'
offer
up
is "the image is built from the exported source" [ "$code" = 0 ]
is "the server runs" answers
is_version() { [ "$(docker exec proidentity-server /app/proidentity release-check --version | sed -n 's/^Version: //p')" = "$version" ]; }
is "it is version $version" is_version

# Now everything with Docker from the signed package. everything.sh tries more of it, with test keys.
"$docker/down.sh" -v > "$out" 2>&1
install() {
  PROIDENTITY_RELEASE_BASE="file://$work/base" sh "$files/install.sh" docker > "$out" 2>&1
  code=$?
}
package="$work/base/v$version/ProIdentity-Access-Server-$version-linux-amd64.tar.gz"
printf 'x' | dd of="$package" bs=1 seek=1000000 conv=notrunc 2>/dev/null
install
is "one byte of the package changed: refused, and nothing is there" eval '[ "$code" = 1 ] && says "signature is for another package" && [ ! -e /opt/proidentity ]'
offer
install
is "everything from the signed package" eval '[ "$code" = 0 ] && says "The server runs" && answers'
is "it is version $version, too" is_version

echo "== $passed passed, $failed failed"
[ "$failed" = 0 ]
