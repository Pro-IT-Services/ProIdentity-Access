#!/usr/bin/env bash
# Builds and starts the Docker server from an exported source, before its release is
# public, against a stand-in for GitHub:
#
#   docker.sh RELEASES OLD-PROGRAM
#
# RELEASES comes from tools/testrelease -source-only and has 0.7.90 and 0.7.91.
# OLD-PROGRAM is the one of a release before 0.7.40. It needs root and Docker, and
# only a machine that is set back afterwards.
set -u

releases="$(realpath "$1")"
old_program="$(realpath "$2")"
work="/srv/docker"
web="http://172.17.0.1:8000"
passed=0
failed=0
out="$work/out"
mkdir -p "$work/base"

(cd "$work/base" && exec python3 -m http.server 8000 >"$work/web.log" 2>&1) &
server=$!
card="$(ip route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)"
# offline -I or -D: nothing new gets out of this machine, or it does again.
offline() {
  for chain in OUTPUT DOCKER-USER; do
    iptables "$1" "$chain" -o "$card" -m conntrack --ctstate NEW -j REJECT
  done
}
# Also if this ends halfway: others may need the network.
trap 'kill $server; offline -D 2>/dev/null' EXIT

# source VERSION: the source as somebody gets it with git clone, for the test keys.
# The settings of the server stay, as with git pull.
source_of() {
  env="$(cat "$work/source/docker/.env" 2>/dev/null)"
  rm -rf "$work/source"
  cp -r "$releases/v$1/source" "$work/source"
  chmod +x "$work"/source/docker/*.sh
  sed -i 's|^WORKDIR /src\r*$|&\nENV GOFLAGS=-tags=relsigtest|' "$work/source/Dockerfile"
  [ -z "$env" ] || printf '%s\n' "$env" > "$work/source/docker/.env"
}

offer() {
  rm -rf "$work/base/"*
  cp -r "$releases/v$1" "$work/base/"
  rm -rf "$work/base/v$1/source"
}

up() {
  PROIDENTITY_RELEASE_BASE="$web" "$work/source/docker/up.sh" "$@" > "$out" 2>&1
  code=$?
}
says() { tr '\n' ' ' < "$out" | grep -Eq -- "$1"; }
container() { docker inspect -f '{{.Id}} {{.State.StartedAt}} {{.State.Running}}' proidentity-server 2>/dev/null; }
image() { docker image inspect -f '{{.Id}}' proidentity/server:local 2>/dev/null; }
answers() {
  for _ in $(seq 1 60); do
    curl -fsS -o /dev/null http://127.0.0.1:8080/api/v1/info 2>/dev/null && return 0
    sleep 1
  done
  return 1
}
running_version() { docker exec proidentity-server /app/proidentity release-check --version | sed -n 's/^Version: //p'; }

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
    [ -z "${STOP:-}" ] || exit 1
  fi
}
# stops WHAT TEXT: up.sh ends with an error, and image and container are the same.
stops() {
  text="$2"
  before="$(image) $(container)"
  up
  is "$1" eval '[ "$code" != 0 ] && says "$text" && [ "$before" = "$(image) $(container)" ]'
}

msi="ProIdentity-Access-0.7.91.msi"
source_of 0.7.91
"$work/source/docker/host-prep.sh" >/dev/null 2>&1

offer 0.7.91
rm "$work/base/v0.7.91/$msi"
stops "an installer is missing at the release: no image" "$msi isn.t at $web/v0.7.91/$msi \(404\). This source is version 0.7.91.*Nothing was built"
is "without an image, --no-build isn't named" eval '! says "no-build"'
offer 0.7.91
printf 'x' | dd of="$work/base/v0.7.91/$msi" bs=1 seek=5000 conv=notrunc 2>/dev/null
stops "one byte of an installer changed: no image" "$msi from .*size or checksum"
offer 0.7.91
printf 'x' >> "$work/base/v0.7.91/ProIdentity-Access-0.7.40.pkg"
stops "the bridge is longer than its text says: no image" "0.7.40.pkg from .*size or checksum"
offer 0.7.91
echo x > "$work/source/internal/api/client_updates/windows-amd64/ProIdentity-Access-0.7.39.msi"
stops "an installer that no text names: no image" "no signed text names it"
rm "$work/source/internal/api/client_updates/windows-amd64/ProIdentity-Access-0.7.39.msi"
web_of="$web"
web="http://172.17.0.1:1"
stops "the address is unreachable: no image" "can.t be loaded"
web="$web_of"

rm -f "$work/web.log"; kill $server; (cd "$work/base" && exec python3 -m http.server 8000 >"$work/web.log" 2>&1) & server=$!
sleep 1
up
is "image from the exported source" [ "$code" = 0 ]
is "the container runs" answers
is "it is version 0.7.91" [ "$(running_version)" = 0.7.91 ]
is "a new server has HTTPS of its own at port 443, and up.sh names address and code" eval \
  'says "in a browser or in the Access app: +https://[0-9.]+ .*$(docker exec proidentity-server /app/proidentity https-code)" && curl -fsSk -o /dev/null https://127.0.0.1/api/v1/info'
is "loaded were the four installers, all from this release" eval \
  '[ "$(grep -o "GET [^ ]*" "$work/web.log" | sort -u | wc -l)" = 4 ] && ! grep -o "GET [^ ]*" "$work/web.log" | grep -qv "^GET /v0.7.91/ProIdentity-Access-0.7.\(40\|91\).\(msi\|pkg\)$"'

# Every file that the feed names, from the running server.
for system in windows windows-amd64 darwin-arm64; do
  api="http://127.0.0.1:8080/api/v1/client-updates/$system"
  curl -fsS "$api/latest" > "$work/feed" || : > "$work/feed"
  python3 - "$work/feed" > "$work/names" <<'END'
import base64, json, sys
try:
    feed = json.load(open(sys.argv[1]))
except ValueError:
    sys.exit()
print(feed['url'], feed['sha256'])
for e in feed['releases']:
    text = dict(l.split(':', 2)[::2] for l in base64.b64decode(e['text']).decode().splitlines()[1:])
    print(e['url'], text['sha256'])
END
  is "$system: the feed names two installers on this server" eval '[ "$(grep -c "^/api/v1/client-updates/" "$work/names")" = 2 ]'
  while read -r url sum; do
    is "$system: ${url##*/} comes from this server" \
      [ "$(curl -fsS "$api/${url##*/}" | sha256sum | cut -d ' ' -f 1) $(curl -fsS "http://127.0.0.1:8080$url" | sha256sum | cut -d ' ' -f 1)" = "$sum $sum" ]
  done < "$work/names"
done

# Before the release is public, on the build PC: the folder is filled already.
source_of 0.7.91
for system in windows-amd64 darwin-arm64; do
  cp "$releases"/v0.7.91/*."$([ $system = windows-amd64 ] && echo msi || echo pkg)" "$work/source/internal/api/client_updates/$system/"
done
echo "$(date)" > "$work/source/docs/changed" # or the build takes all from its cache
web="http://172.17.0.1:1"
up
is "with a filled folder nothing is loaded" eval '[ "$code" = 0 ] && answers'
web="$web_of"

# An older source.
source_of 0.7.90
offer 0.7.90
stops "an older source stops before the build" "This source is version 0.7.90, but this server already has 0.7.91.*Please wait for the next version.*up.sh --go-back"
is "it didn't begin to build" eval '! says "FROM|load build definition"'
before="$(image)"
PROIDENTITY_RELEASE_BASE="$web" "$work/source/docker/build.sh" > "$out" 2>&1
code=$?
is "also with build.sh" eval '[ "$code" != 0 ] && [ "$before" = "$(image)" ] && says "already has 0.7.91"'
settings="$work/source/docker/.env"
cp "$settings" "$work/env"
for image_line in 'proidentity/server:local   # built here' '"proidentity/server:local" # built here' "'proidentity/server:local'"; do
  sed -i "s|^PROIDENTITY_IMAGE=.*|PROIDENTITY_IMAGE=$image_line|" "$settings"
  stops "also with PROIDENTITY_IMAGE=$image_line" "already has 0.7.91"
done
sed -i '/^MYSQL_PASSWORD=/d' "$settings"
stops "settings that Compose can't read: no image" "doesn.t name the image of the server"
cp "$work/env" "$settings"
rm "$work/base/v0.7.90/ProIdentity-Access-0.7.90.pkg"
before="$(image) $(container)"
up --go-back
is "a build that fails: the server still runs, --no-build is named" eval '[ "$code" != 0 ] && [ "$before" = "$(image) $(container)" ] && says "wasn.t built.*up.sh --no-build" && answers'

"$work/source/docker/down.sh" > "$out" 2>&1
offline -I
up --no-build
is "--no-build starts the old image without a network" eval '[ "$code" = 0 ] && answers && [ "$(running_version)" = 0.7.91 ]'
offline -D

offer 0.7.90
up --go-back
is "--go-back builds the older source" eval '[ "$code" = 0 ] && answers && [ "$(running_version)" = 0.7.90 ]'
up --back
is "a word that up.sh doesn't know" eval '[ "$code" = 1 ] && says "Usage"'

# An image before 0.7.40 doesn't say its version.
mkdir -p "$work/oldimage"
cp "$old_program" "$work/oldimage/proidentity"
printf 'FROM proidentity/server:local\nCOPY proidentity /app/proidentity\nRUN chmod 755 /app/proidentity\n' > "$work/oldimage/Dockerfile"
docker build -q -t proidentity/server:local "$work/oldimage" > "$out" 2>&1
up
is "an image from before 0.7.40 is replaced" eval '[ "$code" = 0 ] && answers && [ "$(running_version)" = 0.7.90 ]'

docker image rm -f proidentity/server:local >/dev/null 2>&1
up --no-build
is "--no-build without an image" eval '[ "$code" = 1 ] && says "there is no image proidentity/server:local yet"'

echo "== $passed passed, $failed failed"
[ "$failed" = 0 ]
