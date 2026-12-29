#!/usr/bin/env bash
# Everything with Docker, as the README of the public repository says it, on an empty machine:
#
#   everything.sh RELEASES README LAB
#
# RELEASES comes from tools/testrelease and has 0.7.91 and 0.7.92, both with -agents (signed ones in the folder agents) and
# -tags remote,softkey. LAB is the program remote/cmd/lab with the tag softkey. STOP=1 ends with the first failure.
#
# It needs root, systemd, apt, python3, 4 GB of memory and 25 GB of free disk space, and changes the machine for good, also its trusted certificates: only for
# machines that are set back afterwards. Docker need not be there.
set -u

releases="$(realpath "$1")"
readme="$(realpath "$2")"
lab="$(realpath "$3")"
tools="$(cd "$(dirname "$0")" && pwd)"
repo="Pro-IT-Services/ProIdentity-Access"
work="/srv/everything"
etc="/etc/proidentity"
opt="/opt/proidentity"
lan="$(ip -o route get 192.0.2.1 | sed 's/.* src \([^ ]*\).*/\1/')"
passed=0
failed=0
mkdir -p "$work/base"

# --- github.com, in a network of its own, so that port 443 stays free here ---------------------

openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=stand-in for GitHub" \
  -addext "subjectAltName=DNS:github.com,DNS:api.github.com" -keyout "$work/key" -out "$work/crt" 2>/dev/null
cat "$work/key" "$work/crt" > "$work/github.pem"
cp "$work/crt" /usr/local/share/ca-certificates/standin.crt
update-ca-certificates >/dev/null 2>&1
grep -q " github.com" /etc/hosts || echo "10.99.9.2 github.com api.github.com" >> /etc/hosts
ip netns add github
ip link add github0 type veth peer name github1 netns github
ip addr add 10.99.9.1/30 dev github0
ip link set github0 up
ip -n github addr add 10.99.9.2/30 dev github1
ip -n github link set github1 up
sed "s/('127.0.0.1', 443)/('10.99.9.2', 443)/" "$tools/standin.py" > "$work/standin.py"
ip netns exec github python3 "$work/standin.py" "$work" "$work/github.pem" &
standin=$!
trap 'kill $standin $tls 2>/dev/null' EXIT
tls=""

offer() { # VERSION: from now on this is the only and newest release
  mkdir -p "$work/base"
  cp -r "$releases/v$1" "$work/base/"
  echo "$1" > "$work/base/latest"
}

# --- the checks ------------------------------------------------------------------------------

run() {
  said="$(timeout 1500 "$@" 2>&1 </dev/null)"
  code=$?
}
says() { printf '%s\n' "$said" | tr -d '\r' | tr '\n' ' ' | grep -Eq -- "$1"; }
is() {
  what="$1"
  shift
  if "$@"; then
    passed=$((passed + 1))
    echo "ok    $what"
  else
    failed=$((failed + 1))
    echo "FAIL  $what"
    printf '%s\n' "$said" | sed 's/^/        /' | tail -n 25
    [ -z "${STOP:-}" ] || exit 1
  fi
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
# from_readme END: the command of the README that ends with these words.
from_readme() {
  tr -d '\r' < "$readme" | sed 's/\\|/|/g' | grep -oE '`(curl|sudo) [^`]*`' | tr -d '`' | grep -E -- "$1\$" | head -n 1 | grep . || exit 1
}
answers() { until_true 60 curl -fsSk -o /dev/null "https://$lan/api/v1/info"; }
version() { docker exec proidentity-server /app/proidentity release-check --version | sed -n 's/^Version: //p'; }
sql() { docker exec -i proidentity-db sh -c 'mariadb -N -uroot -p"$MARIADB_ROOT_PASSWORD" "$MARIADB_DATABASE"' <<< "$1"; }
running() { docker ps --format '{{.Names}}' | sort | tr '\n' ' '; }
scanner_says() { said="$(proidentity scanner status 2>&1)"; says "$1"; }
setting() { sed -n "s/^$1=//p" "$etc/docker.env"; }
signs_in() { curl -fsSk -o /dev/null -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$1\"}" "https://$lan/api/v1/auth/login"; }
state() { find "$opt" "$etc" -printf '%p %m %s %T@\n' | sort; docker ps -q --no-trunc; }

all="docker-guard-1 docker-relay-1 docker-tunnel-1 proidentity-db proidentity-scanner-line-1 proidentity-scanner-scanner-1 proidentity-scanner-signatures-1 proidentity-server "

echo "== $(. /etc/os-release; echo "$PRETTY_NAME"), $(awk '$1 == "MemTotal:" { print int($2 / 1024) }' /proc/meminfo) MB of memory"
offer 0.7.91
until_true 10 curl -fsS -o /dev/null "https://api.github.com/repos/$repo/releases/latest"
line="$(from_readme 'sh -s docker')"

# --- from an empty machine ---------------------------------------------------------------------

sed 's/^\(MemTotal: *\)[0-9]*/\11000000/; s/^\(SwapTotal: *\)[0-9]*/\10/' /proc/meminfo > "$work/meminfo"
mount --bind "$work/meminfo" /proc/meminfo
run bash -c "$line"
umount /proc/meminfo
is "too little memory: it says so before it begins" eval '[ "$code" = 1 ] && says "has 976 MB of memory, and this needs 1800 MB. Nothing was changed" && [ ! -e "$opt" ] && ! command -v docker >/dev/null'

run python3 "$tools/answer.py" "Enter for 1:" 2 "curl -fsSL https://github.com/$repo/releases/latest/download/install.sh | sudo sh"
password="$(printf '%s' "$said" | tr -d '\r' | sed -n 's/^Sign in as admin.*: //p')"
own="$(docker exec proidentity-server /app/proidentity https-code)"
is "one line and a 2: address, code and password stand at the end" eval '[ "$code" = 0 ] && says "Installing docker.io" && says "The server runs" && says "https://$lan .*$own" && answers && signs_in "$password"'
is "all of it runs, also the scanner" [ "$(running)" = "$all" ]
is "the settings with the secrets belong to root alone" [ "$(stat -c '%U %a' "$etc/docker.env")" = "root 600" ]
is "the program in the image is the one of the signed package" eval '[ "$(docker exec proidentity-server sha256sum /app/proidentity | cut -d " " -f 1)" = "$(tar -xzOf "$releases"/v0.7.91/ProIdentity-Access-Server-0.7.91-linux-amd64.tar.gz ./bin/proidentity | sha256sum | cut -d " " -f 1)" ]'
open="$(ss -ltunH | awk '{ print $1, $5 }' | grep -v -e ' 127\.' -e ' \[::1\]' -e ':22$' -e ':5355$' -e ':68$' -e '%' -e ':518[234][0-9]$' | sort -u | tr '\n' ' ')"
is "open are only HTTPS, the VPN's ports and the relay in the local network" [ "$open" = "$(printf '%s\n' "tcp $lan:7443" "tcp 0.0.0.0:443" "tcp [::]:443" | sort | tr '\n' ' ')" ]
is "nothing leads to the port for computers outside" eval '! docker port docker-tunnel-1 | grep -q .'
scanner_says "waits until remote management is set up"
is "the scanner waits" says "waits until remote management is set up"
run bash -c "$(from_readme 'proidentity status')"
is "status" eval '[ "$code" = 0 ] && says "0.7.91, with Docker: running.*Remote management: off.*https://$lan"'
sql "CREATE TABLE kept_here (x INT)"
run bash -c "$line"
is "the same line once more: nothing is lost, and the password isn't shown again" eval '[ "$code" = 0 ] && answers && [ "$(sql "SHOW TABLES LIKE \"kept_here\"")" = kept_here ] && ! says "Sign in as admin" && [ "$(running)" = "$all" ]'

# --- remote management, and the scanner that comes by itself -------------------------------------

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=test" -addext "subjectAltName=IP:$lan" -keyout "$work/k" -out "$work/ca" 2>/dev/null
cat "$work/k" "$work/ca" > "$work/tls.pem"
python3 "$tools/tls.py" "$lan" "$work/tls.pem" &
tls=$!
run python3 "$tools/switchon.py" "$lan" "$etc/docker.env" "$work/totp"
is "an admin switches remote management on, without a command on the server" [ "$code" = 0 ]
setting WG_ADMIN_PASS > "$work/password"
lab_as() { # WORD ...: as the app of the first admin. Each code counts once
  word="$1"
  shift
  for _ in 1 2 3; do
    run "$lab" "$word" -server "https://$lan:8444" -ca "$work/ca" -password "$work/password" -keys "$work/keys" -codes "$work/totp" "$@"
    says "401 Unauthorized" || return "$code"
    sleep 31
  done
  return 1
}
lab_as setup
is "the first admin sets it up in the app" [ "$code" = 0 ]
run proidentity remote confirm "$(printf '%s\n' "$said" | sed -n 's/.*remote confirm //p')"
is "and root confirms it" [ "$code" = 0 ]
is "the scanner comes by itself, and waits in the app" until_true 90 scanner_says "State +waiting"
short="$(printf '%s\n' "$said" | sed -n 's/^Short code *//p')"
lab_as admin add-scanner "$short" SCANNER
is "one step in the app lets it in" [ "$code" = 0 ]
is "and it is connected" until_true 60 scanner_says "State +connected"
run proidentity remote outside
is "outside: one command opens that port" eval '[ "$code" = 0 ] && docker port docker-tunnel-1 | grep -q 51850/udp'
run proidentity remote outside off
is "and one closes it" eval '[ "$code" = 0 ] && ! docker port docker-tunnel-1 | grep -q .'

# --- backup and restore --------------------------------------------------------------------------

run bash -c "$(from_readme 'proidentity backup')"
made="$(ls /var/backups/proidentity/*.tar.gz)"
names="$(tar -tzf "$made")"
is "backup: one file, without the storage key" eval '[ "$code" = 0 ] && says "docker cp proidentity-server:/var/lib/proidentity/storage.key" && ! printf "%s" "$names" | grep -q "storage.key" &&
  [ "$(printf "%s\n" "$names" | grep -cx -e proidentity.sql -e etc/proidentity/docker.env -e var/lib/proidentity/https.pem -e var/lib/proidentity/remote/setup)" = 4 ]'
sed -nE 's/^(PROIDENTITY_JWT_SECRET|WG_ADMIN_PASS|MYSQL_[A-Z_]*PASSWORD)=//p' "$etc/docker.env" > "$work/secrets"
is "no secret of this machine is in it" eval '[ "$(wc -l < "$work/secrets")" = 4 ] && ! tar -xzOf "$made" | grep -aFf "$work/secrets"'
sql "DROP TABLE kept_here"
mkdir "$work/r"
tar -xzf "$made" -C "$work/r"
sed -i '/sandbox mode/d; s/^-- Dump completed/\\! touch \/by-sql\n&/' "$work/r/proidentity.sql"
tar -czf "$work/bad.tar.gz" -C "$work/r" $(ls "$work/r")
run proidentity restore "$work/bad.tar.gz"
is "restore: a command that somebody has put into the database isn't run" eval '[ "$code" = 1 ] && says "The server runs as before, with its own data" && answers && ! docker exec proidentity-db test -e /by-sql'
run bash -c "$(from_readme 'proidentity restore FILE' | sed "s|FILE|$made|")"
is "restore" eval '[ "$code" = 0 ] && says "Restored. The server runs" && answers && [ "$(sql "SHOW TABLES LIKE \"kept_here\"")" = kept_here ] && [ "$(docker exec proidentity-server /app/proidentity https-code)" = "$own" ]'
is "and the scanner is connected again" until_true 60 scanner_says "State +connected"

# --- updates -------------------------------------------------------------------------------------

offer 0.7.92
package="$work/base/v0.7.92/ProIdentity-Access-Server-0.7.92-linux-amd64.tar.gz"
printf 'x' | dd of="$package" bs=1 seek=1000000 conv=notrunc 2>/dev/null
before="$(state)"
run bash -c "$(from_readme 'proidentity update')"
is "update: a changed package is refused, and nothing has changed" eval '[ "$code" = 1 ] && says "damaged or was changed" && [ "$(state)" = "$before" ]'
offer 0.7.92
image="$(docker inspect -f '{{.Image}}' proidentity-server)"
run bash -c "$(from_readme 'proidentity update')"
is "update: one command brings all containers to the new version" eval '[ "$code" = 0 ] && says "Updated ProIdentity Access server to 0.7.92" && answers && [ "$(version)" = 0.7.92 ] && [ "$(running)" = "$all" ] && ! docker image inspect "$image" >/dev/null 2>&1'
is "and the scanner is connected again, without anybody" until_true 60 scanner_says "State +connected"
run bash "$releases/v0.7.91/install.sh" docker
is "the script of an older release doesn't go back by itself" eval '[ "$code" = 1 ] && says "version 0.7.92 is installed.*older version 0.7.91" && [ "$(version)" = 0.7.92 ]'
offer 0.7.91
run bash "$releases/v0.7.91/install.sh" docker --go-back
is "but with --go-back" eval '[ "$code" = 0 ] && answers && [ "$(version)" = 0.7.91 ]'

# --- a server from "git clone", as it was done before 0.8.0 ---------------------------------------

old="/home/anna/ProIdentity-Access/server"
mkdir -p "$old/docker"
cp "$opt"/docker/* "$old/docker/"
grep -v -e '^PROIDENTITY_REMOTE' -e '^PROIDENTITY_SCANNER' -e _MEMORY "$etc/docker.env" > "$old/docker/.env"
proidentity scanner remove >/dev/null 2>&1
docker rm -f proidentity-server docker-relay-1 docker-tunnel-1 docker-guard-1 >/dev/null
rm -rf "$opt" "$etc" /usr/local/bin/proidentity
(cd "$old/docker" && docker compose --env-file .env -f docker-compose.yml -f docker-compose.https.yml up -d --no-build) >/dev/null 2>&1
answers
# Its settings of git, its scripts and its Compose files may start something. Nobody does.
useradd -m anna 2>/dev/null
mkdir -p "$old/../.git"
printf '[core]\n\tfsmonitor = "touch %s/trace"\n' "$work" > "$old/../.git/config"
for script in "$old"/docker/*.sh; do printf '#!/bin/sh\ntouch %s/trace\n' "$work" > "$script"; done
chown -R anna: /home/anna
cp "$old/docker/docker-compose.yml" "$work/compose.yml"
printf '# mine\n' >> "$old/docker/docker-compose.yml"
line="$(from_readme 'sh -s update')"
run bash -c "$line"
is "a server from git clone whose Compose file was changed: it says so, and does nothing" eval '[ "$code" = 1 ] && says "$old/docker/docker-compose.yml isn.t as we have made it" && answers && [ ! -e "$opt" ]'
sed 's/$/\r/' "$work/compose.yml" > "$old/docker/docker-compose.yml" # as some releases had it
run bash -c "$line"
is "a server from git clone: one line takes it over, with its settings and its database" eval '[ "$code" = 0 ] && says "Taking over the Docker server from $old/docker" && answers && says "To add it here: sudo proidentity scanner on" && [ "$(running)" = "proidentity-db proidentity-server " ] && [ "$(sql "SHOW TABLES LIKE \"kept_here\"")" = kept_here ]'
run proidentity remote on
is "one command adds relay, tunnel and guard" eval '[ "$code" = 0 ] && [ "$(running)" = "docker-guard-1 docker-relay-1 docker-tunnel-1 proidentity-db proidentity-server " ]'
run proidentity scanner on
is "and one command adds the scanner" eval '[ "$code" = 0 ] && answers && [ "$(running)" = "$all" ]'
is "and nothing of the old folder was started" [ ! -e "$work/trace" ]
is "and it keeps its certificate" [ "$(docker exec proidentity-server /app/proidentity https-code)" = "$own" ]
printf 'services:\n  proidentity:\n    ports: !override\n      - "127.0.0.1:443:8443/tcp"\n      - "127.0.0.1:8080:8080/tcp"\n  relay:\n    mem_limit: 99m\n' > "$etc/docker-compose.own.yml"
run proidentity restart
is "a Compose file of one's own counts most" eval '[ "$code" = 0 ] && [ "$(docker port proidentity-server 8443/tcp)" = 127.0.0.1:443 ] && ! docker port proidentity-server | grep -q 0.0.0.0 && [ "$(docker inspect -f "{{.HostConfig.Memory}}" docker-relay-1)" = 103809024 ]'
run proidentity remote off
run proidentity restart
is "remote off: relay, tunnel and guard are away, also after a restart" eval '[ "$code" = 0 ] && ! running | grep -q -e guard -e relay -e tunnel'
run proidentity remote outside
is "and nothing opens a port for them" eval '[ "$code" = 1 ] && says "First: sudo proidentity remote on"'

# --- a new server where another program has the port of the relay ----------------------------------

proidentity scanner remove >/dev/null 2>&1
"$opt/docker/down.sh" -v >/dev/null 2>&1
rm -rf "$opt" "$etc" /usr/local/bin/proidentity
python3 -m http.server 7443 >/dev/null 2>&1 &
other=$!
run bash -c "$(from_readme 'sh -s docker')"
is "a new server where another program has port 7443: it runs, and says what is missing" eval '[ "$code" = 0 ] && says "The server runs without them. Later: sudo proidentity remote on.*Sign in as admin" && answers && ! running | grep -q -e guard -e relay -e tunnel'
kill "$other"
run proidentity remote on
is "and one command adds it later" eval '[ "$code" = 0 ] && [ "$(running)" = "$all" ]'

echo "== $passed passed, $failed failed"
[ "$failed" = 0 ]
