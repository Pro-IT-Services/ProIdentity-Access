#!/usr/bin/env bash
# Remote management with Docker, from a source as after "git pull":
#
#   remote-docker.sh RELEASES LAB
#
# RELEASES comes from tools/testrelease -source-only -agents, with a signed folder agents in the source, and has
# 0.7.91 and 0.7.92. LAB is the program remote/cmd/lab. It needs root, Docker with Compose, curl, jq and nc, and only a
# machine that is set back afterwards.
set -u

releases="$(realpath "$1")"
lab="$(realpath "$2")"
tools="$(cd "$(dirname "$0")" && pwd)"
. "$tools/vpn.sh"
work="/srv/docker"
web="http://172.17.0.1:8000"
passed=0
failed=0
out="$work/out"
env_file="$work/source/docker/.env"
card="$(ip route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)"
lan="$(ip -4 -o addr show dev "$card" | awk '{sub("/.*", "", $4); print $4; exit}')"
mkdir -p "$work/base"
(cd "$work/base" && exec python3 -m http.server 8000 >"$work/web.log" 2>&1) &
trap 'kill $!' EXIT

source_of() {
  env="$(cat "$env_file" 2>/dev/null)"
  rm -rf "$work/source" "$work/base/"*
  cp -r "$releases/v$1/source" "$work/source"
  cp -r "$releases/v$1" "$work/base/"
  rm -rf "$work/base/v$1/source"
  chmod +x "$work"/source/docker/*.sh
  # The releases have test keys. PROIDENTITY_GO_TAGS below takes the place of this.
  [ -n "$(printf '%s' "$env" | grep PROIDENTITY_GO_TAGS)" ] || sed -i 's|^WORKDIR /src\r*$|&\nENV GOFLAGS=-tags=relsigtest|' "$work/source/Dockerfile"
  [ -z "$env" ] || printf '%s\n' "$env" > "$env_file"
}
up() {
  PROIDENTITY_RELEASE_BASE="$web" "$work/source/docker/up.sh" "$@" > "$out" 2>&1
  code=$?
}
says() { tr '\n' ' ' < "$out" | grep -Eq -- "$1"; }
compose() { (cd "$work/source/docker" && docker compose --env-file .env -f docker-compose.yml -f docker-compose.remote.yml -f docker-compose.outside.yml --profile remote "$@"); }
container() { docker inspect -f "{{.Id}} {{.State.StartedAt}}" "$(compose ps -q "$1")" 2>/dev/null; }
pid_of() { docker inspect -f '{{.State.Pid}}' "$(compose ps -q "$1")"; }
images() { for s in proidentity relay tunnel guard; do docker inspect -f '{{.Image}}' "$(compose ps -q "$s")"; done | sort -u; }
newest() { docker image inspect -f '{{.Id}}' proidentity/server:local; }
remote_sh() {
  "$work/source/docker/remote.sh" "$@" > "$out" 2>&1
  code=$?
}
in_server() { compose exec -T proidentity "$@"; }
status_says() {
  in_server /app/proidentity remote status > "$out" 2>&1
  says "$1"
}
answers() {
  for _ in $(seq 1 60); do
    curl -fsS -o /dev/null http://127.0.0.1:8080/api/v1/info 2>/dev/null && return 0
    sleep 1
  done
  return 1
}
until_true() {
  tries="$1"
  shift
  while ! "$@"; do
    tries=$((tries - 1))
    [ "$tries" -gt 0 ] || return 1
    sleep 1
  done
}
device() {
  "$lab" device -settings "$work/device.json" -server "$lan:51850" -for "$1s" > "$work/device" 2>&1 &
  device=$!
}
device_ends_connected() {
  wait "$device"
  code=$?
  cp "$work/device" "$out"
  [ "$code" = 0 ]
}
connects() {
  device 8
  device_ends_connected
}
# In its own network the server reaches its address in the VPN itself. Its image has no
# openssl, so there a connection is enough.
vpn_side() { in_server timeout 3 nc -q 1 10.8.0.1 7443 </dev/null >/dev/null 2>&1; }
# Before somebody has set it up, the relay has no certificate and closes at once. Docker itself answers at the port of this
# machine, so the relay's own one counts, too.
lan_side() { nsenter -t "$(pid_of relay)" -n ss -ltnH 'sport = :7443' | grep -q . && timeout 5 openssl s_client -connect "$lan:7443" </dev/null 2>&1 | grep -q CONNECTED; }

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

echo "== $(. /etc/os-release; echo "$PRETTY_NAME"), Docker $(docker version -f '{{.Server.Version}}'), AppArmor: $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo no)"
source_of 0.7.91
"$work/source/docker/host-prep.sh" >/dev/null 2>&1

remote_sh on
is "before there is a server: remote.sh says so" eval '[ "$code" = 1 ] && says "there is no server yet. Run ./up.sh first"'
up
is "without an address for relay and tunnel: only the server" eval '[ "$code" = 0 ] && answers && [ "$(docker ps -q | wc -l)" = 2 ]'
remote_sh on
is "remote.sh finds the address of this machine, and says what this image needs" eval '[ "$code" = 1 ] && says "Computers in your network will reach this server at $lan, port 7443" && says "has no remote management. Run ./up.sh now" && grep -qx "PROIDENTITY_REMOTE_BIND=$lan" "$env_file"'
printf 'PROIDENTITY_GO_TAGS=relsigtest,remote,lab\n' >> "$env_file"
source_of 0.7.91

mv "$work/base/v0.7.91"/agent-*-linux-arm64 "$work/agent"
docker builder prune -af >/dev/null 2>&1 # or it takes the step from an earlier build
up
is "the build stops if a program of the agent is missing" eval '[ "$code" != 0 ] && answers && says "agent-[0-9.]*-linux-arm64"'
cp "$work/agent" "$work/base/v0.7.91/$(sed -n 's/^linux-arm64:[0-9]*:[0-9a-f]* [0-9]* //p' "$work/source/agents/release.txt")"
up
is "up.sh with an address starts all five containers" eval '[ "$code" = 0 ] && answers && [ "$(docker ps -q | wc -l)" = 5 ]'
is "all have the same image" [ "$(images)" = "$(newest)" ]
is "the image has the agent, as it was signed" eval 'in_server ls /app/agents > "$out" && says "release.sig" && [ "$(wc -l < "$out")" = 10 ]'
remote_sh off
is "remote.sh off, though it was never on: no error" until_true 5 eval '[ "$code" = 0 ] && [ "$(docker ps -q | wc -l)" = 2 ]'
compose rm -sf relay tunnel guard >/dev/null 2>&1
admin="$(admin_token)"
as "$admin" POST /admin/servers '{"name":"one","endpoint":"10.99.0.1","port":51820,"interface_name":"wg0","subnet":"10.8.0.0/24"}' >/dev/null
is "off is off" status_says "^Remote management: off"
docker builder prune -af >/dev/null 2>&1
before="$(container proidentity)"
remote_sh on
is "remote.sh on, without a build cache: relay, tunnel and guard start" eval '[ "$code" = 0 ] && [ "$(docker ps -q | wc -l)" = 5 ]'
is "the server's container wasn't touched" [ "$(container proidentity)" = "$before" ]
quarter="$(awk '$1 == "MemTotal:" { printf "%.0f", $2 * 256 }' /proc/meminfo)"
is "the memory limits are at most a quarter of the machine" eval '[ "$(docker inspect -f "{{.HostConfig.Memory}}" "$(compose ps -q relay)")" -le "$quarter" ] && [ "$(docker inspect -f "{{.HostConfig.Memory}}" "$(compose ps -q tunnel)")" -le 805306368 ]'
sleep 3
is "nothing is open before it is switched on" eval '! lan_side'
is "the relay is there for the panel, which only then lets anybody switch it on" in_server test -S /run/proidentity/relay/relay.sock
is "the server knows them, and says nothing about strangers" eval '! docker logs "$(compose ps -q proidentity)" 2>&1 | grep -q "was refused"'
is "neither has locked itself, both wait" eval '[ "$(docker inspect -f "{{.RestartCount}}" "$(compose ps -q relay)")" = 0 ] && [ "$(docker inspect -f "{{.RestartCount}}" "$(compose ps -q tunnel)")" = 0 ]'

is "no port leads to the tunnel" eval '! docker port "$(compose ps -q tunnel)" | grep -q .'
remote_sh outside
is "remote.sh outside opens it, names it, and touches only tunnel and guard" eval '[ "$code" = 0 ] && says "forward this port to $lan" && docker port "$(compose ps -q tunnel)" | grep -q "51850/udp" && [ "$(container proidentity)" = "$before" ]'
sleep 3

in_server /app/proidentity remote lab on "$lan" 1 > "$work/device.json" 2>"$out"
is "switched on" until_true 30 status_says "on +Relay: +running.*tcp 10.8.0.1:7443, tcp in its container +Tunnel: running.*udp in its container"
is "a device outside reaches the relay" connects
is "the side of the local network answers" lan_side
is "the side of the VPN answers" vpn_side
is "the guard has set its rules on this machine" eval 'iptables -t mangle -S PREROUTING > "$out"; [ "$(grep -c -- "-s 172.30.25[01].2/32 .*--ctdir ORIGINAL -j DROP" "$out")" = 2 ]'
for s in relay tunnel; do
  is "$s can't open a connection to anybody" eval '! nsenter -t "$(pid_of $s)" -n timeout 4 curl -s -o /dev/null http://172.17.0.1:8000/'
done
iptables -t mangle -F PREROUTING
is "rules that somebody takes away come back" until_true 60 eval '[ "$(iptables -t mangle -S PREROUTING | grep -c ORIGINAL)" = 2 ]'
for s in relay:64102 tunnel:64103; do
  pid="$(pid_of "${s%:*}")"
  is "${s%:*}: its own user, no rights, locked" eval '[ "$(awk "/^Uid/{print \$2}" /proc/$pid/status)" = "${s#*:}" ] && grep -q "^CapEff:.0000000000000000" /proc/$pid/status && grep -q "^CapBnd:.0000000000000000" /proc/$pid/status && [ "$(awk "/^Seccomp_filters/{print \$2}" /proc/$pid/status)" = 2 ]'
done

# A new container of Control has a new network. The old ports on the side of the VPN lead
# nowhere, and the device outside shouldn't notice.
device 40
sleep 4
compose up -d --no-deps --no-build --force-recreate proidentity > "$out" 2>&1
is "a new container of the server" eval 'answers && [ "$(container proidentity)" != "$before" ]'
is "the side of the VPN works again" until_true 20 vpn_side
is "the side of the local network, too" lan_side
is "a device outside comes back by itself" device_ends_connected

docker kill -s KILL "$(compose ps -q tunnel)" >/dev/null
docker start "$(compose ps -q -a tunnel)" >/dev/null
is "after a crash of the tunnel a device comes back" until_true 3 connects

# git pull, and up.sh as always.
source_of 0.7.92
up
is "up.sh with a newer source" eval '[ "$code" = 0 ] && answers'
is "all containers have the new image" eval '[ "$(images)" = "$(newest)" ] && [ "$(in_server /app/proidentity release-check --version | sed -n "s/^Version: //p")" = 0.7.92 ]'
is "it is still on, and a device connects" until_true 5 connects

# Somebody brings only the server up to date: the reason and the command are named.
source_of 0.7.91
printf '\n' >> "$work/source/LICENSE"
(cd "$work/source" && PROIDENTITY_RELEASE_BASE="$web" docker compose --env-file docker/.env -f docker/docker-compose.yml -f docker/docker-compose.remote.yml build proidentity) > "$out" 2>&1
compose up -d --no-deps --no-build proidentity > "$out" 2>&1
answers
is "the containers still have the old image: a pause that says what to do" until_true 30 status_says "paused +the (relay|tunnel) still runs another version of the program after a new start. Bring all containers to the same image: sudo PROIDENTITY_FORCE_UPDATE=1 proidentity update"
sleep 20
is "no endless starts" eval '[ "$(docker inspect -f "{{.RestartCount}}" "$(compose ps -q relay)")" -le 2 ]'
up --no-build
is "up.sh brings all to the same image" eval '[ "$code" = 0 ] && [ "$(images)" = "$(newest)" ]'
is "and it goes on" until_true 5 connects

remote_sh outside off
is "remote.sh outside off: no port leads to the tunnel, and the rest goes on" eval '[ "$code" = 0 ] && ! docker port "$(compose ps -q tunnel)" | grep -q . && lan_side'

status_is_on() { remote_sh status; [ "$code" = 0 ] && says "Remote management: on"; }
is "remote.sh status" until_true 30 status_is_on # the guard speaks every 20 seconds
compose stop proidentity >/dev/null 2>&1
remote_sh off
is "remote.sh off, but the server doesn't answer: the containers stop, and it says that this isn't for good" until_true 5 eval '[ "$code" = 1 ] && says "isn.t switched off for good" && [ -z "$(compose ps -q --status running relay tunnel guard)" ]'
compose start proidentity >/dev/null 2>&1
answers
remote_sh on
remote_sh off
is "remote.sh off" until_true 5 eval '[ "$code" = 0 ] && says "Remote management is off" && [ "$(docker ps -q | wc -l)" = 2 ] && status_says "switched off"'
for bind in "" 0.0.0.0 203.0.113.5; do
  docker run --rm --network none -e PROIDENTITY_RELAY_LISTEN=0.0.0.0:7443 -e PROIDENTITY_REMOTE_BIND="$bind" --entrypoint /app/proidentity proidentity/server:local relay /run/proidentity > "$out" 2>&1
  is "the relay ends with an explanation when its address is \"$bind\"" says "PROIDENTITY_REMOTE_BIND must be this machine.s address in the local network or in a VPN"
done

echo "== $passed passed, $failed failed"
[ "$failed" = 0 ]
