#!/usr/bin/env bash
# Takes over Docker servers from "git clone", as they were done before 0.8.0, with data in them:
#
#   from-old-docker.sh RELEASES VERSION README TAG...
#
# RELEASES comes from tools/testrelease and has VERSION. Each TAG is a tag or commit of the public repository, which is cloned from the real
# GitHub first. (The tags v0.7.28 to v0.7.37 are all on the source of 0.7.25, that of 0.7.37 is 0012538.)
# README is the one of the public repository: its command is run as it stands there. It needs root, Docker with Compose, the internet and
# 20 GB of free disk space, and changes the machine for good: only for machines that are set back afterwards.
set -u
releases="$(realpath "$1")" version="$2" readme="$(realpath "$3")"
shift 3
tools="$(cd "$(dirname "$0")" && pwd)"
. "$tools/machine.sh"
. "$tools/vpn.sh"
line="$(sed -n 's/\\|/|/g; s/^.*`\(curl [^`]* sh -s update\)`.*$/\1/p' "$readme" | head -n 1)"
[ -n "$line" ] || { echo "the README has no line for an update" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
apt-get -o DPkg::Lock::Timeout=300 install -y -qq jq wireguard-tools nginx iputils-ping git >/dev/null 2>&1

# Everything that needs the real GitHub, before the stand-in takes its name.
mkdir -p /srv/old
for tag in "$@"; do
  { git clone -q "https://github.com/$repo" "/srv/old/$tag" && git -C "/srv/old/$tag" checkout -q "$tag"; } 2>/dev/null || { echo "FAIL  $tag can't be cloned"; exit 1; }
done
prepare_machine
systemctl disable --now mariadb >/dev/null 2>&1
front

sql() { docker exec -i proidentity-db sh -c 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -N -uroot "$MARIADB_DATABASE" -e "$1"' sh "$1"; }
data() {
  sql "SELECT 'user', id, username, email, is_admin, is_active, password_hash, totp_enabled, totp_secret FROM users ORDER BY id;
    SELECT 'server', id, name, endpoint, port, interface_name, subnet, public_key FROM wg_servers ORDER BY id;
    SELECT 'resource', id, name, ip_address, ports FROM resources ORDER BY id;
    SELECT 'access', user_id, server_id, bundle_id FROM user_bundle_access ORDER BY 2, 3, 4;" 2>&1
  docker exec proidentity-db sh -c "MYSQL_PWD=\"\$MARIADB_ROOT_PASSWORD\" mariadb-dump $rows -uroot \"\$MARIADB_DATABASE\" $(echo $tables)" 2>&1
}
tunnels() { for i in wg0 wg1; do docker exec proidentity-server sh -c "echo $i \$(wg show $i public-key) \$(wg show $i listen-port)"; done; }
running() { docker ps --format '{{.Names}}' | sort | tr '\n' ' '; }
installed() { docker exec proidentity-server /app/proidentity release-check --version 2>/dev/null | sed -n 's/^Version: //p'; }

for tag in "$@"; do
  docker rm -f $(docker ps -aq) >/dev/null 2>&1
  docker volume rm $(docker volume ls -q) >/dev/null 2>&1
  docker network prune -f >/dev/null
  rm -rf "$opt" "$etc" /usr/local/bin/proidentity /var/backups/proidentity
  folder="/srv/old/$tag/server/docker"
  # The public source of these versions lacked this file, so whoever has such a server has written the settings himself.
  [ -f "$folder/.env.example" ] || printf '%s\n' MYSQL_DATABASE=proidentity MYSQL_USER=proidentity MYSQL_PASSWORD=replace-with-random-db-password \
    MYSQL_ROOT_PASSWORD=replace-with-random-root-password PROIDENTITY_JWT_SECRET=replace-with-random-secret-at-least-32-characters \
    PROIDENTITY_TRUST_LOOPBACK_PROXY=1 WG_ADMIN_USER=admin WG_ADMIN_EMAIL=admin@localhost WG_ADMIN_PASS=replace-with-random-admin-password > "$folder/.env.example"
  sh "$folder/host-prep.sh" >/dev/null 2>&1
  (cd "$folder" && sh ./up.sh) > /srv/old/up.log 2>&1
  if ! answers; then echo "FAIL  $tag doesn't start"; tail -n 15 /srv/old/up.log; failed=$((failed + 1)); continue; fi
  env_file="$folder/.env"
  course
  more
  # Other programs have the port and the network of remote management. Nobody has asked for that, so the update goes on without it.
  python3 -m http.server 7443 >/dev/null 2>&1 &
  other=$!
  docker network create --subnet 172.30.0.0/16 other >/dev/null
  sleep 1
  data="$(data)" tunnels="$(tunnels)" opens="$(opens)"
  client_on anna Test-4711-anna
  is "$tag: before the update a computer is connected, and everything is there" eval 'client_reaches 20 && has_more'

  publish "$releases/v$version" "$version"
  run bash -c "$(printf '%s' "$line" | sed 's/update$/backup/')"
  made="$(ls /var/backups/proidentity/*.tar.gz 2>/dev/null)"
  is "$tag: a backup before the update" eval '[ "$code" = 0 ] && [ -f "$made" ]'
  said="$(timeout 1500 bash -c "$line" 2>&1 </dev/null)"
  code=$?
  is "$tag: one line takes it over" eval '[ "$code" = 0 ] && says "Taking over the Docker server from $folder"'
  env_file="$etc/docker.env"
  is "$tag: version $version runs" eval 'answers && [ "$(installed)" = "$version" ]'
  is "$tag: people, servers, keys, resources and rights are the same" eval '[ -n "$data" ] && [ "$(data)" = "$data" ]'
  is "$tag: both VPN servers are up with their keys and ports" [ "$(tunnels)" = "$tunnels" ]
  is "$tag: people and admin sign in as before, and connect" eval 'token="$(sign_in anna Test-4711-anna)" && [ "$(as "$token" GET /servers | jq length)" = 2 ] && session "$token" "$(sql "SELECT id FROM wg_servers WHERE interface_name = \"wg0\"")" "$work/k" >/dev/null && [ -n "$(admin_token)" ]'
  is "$tag: 2FA, role, profiles, alerts and dashboard are there" has_more
  # A server that stops ends all connections, also when it is updated.
  client_off
  client_on anna Test-4711-anna
  is "$tag: the computer connects once more" client_reaches 20
  is "$tag: sign-in through Nginx" through_nginx
  is "$tag: nothing new answers in the network" eval '[ "$(opens)" = "$opens" ] || { diff <(echo "$opens") <(opens); false; }'
  is "$tag: nothing of remote management runs" [ "$(running)" = "proidentity-db proidentity-server " ]
  is "$tag: the secrets are encrypted, and the key fits" eval 'proidentity storage-key check >/dev/null && [ -z "$(sql "SELECT id FROM wg_servers WHERE private_key NOT LIKE \"enc:v1:%\"")" ]'
  is "$tag: remote management is there and off" eval 'proidentity status | grep -qi "remote management.*off"'
  if [ -f "$made" ]; then
    sql "UPDATE users SET email = 'changed@example.com' WHERE username = 'anna'"
    run proidentity restore "$made"
    is "$tag: its backup comes back into the new version" eval '[ "$code" = 0 ] && answers && [ "$(data)" = "$data" ] && has_more'
  fi
  # Somebody asks for it. As long as it can't be, the server goes on, and also takes later updates.
  run proidentity remote on
  is "$tag: remote on, but another project has the network: the server goes on without it" eval '[ "$code" = 1 ] && says "overlaps.*The server goes on without them" && [ "$(running)" = "proidentity-db proidentity-server " ]'
  docker network rm other >/dev/null
  run proidentity remote on
  is "$tag: remote on, but another program has the port: the same" eval '[ "$code" = 1 ] && says "address already in use.*The server goes on without them" && [ "$(running)" = "proidentity-db proidentity-server " ]'
  said="$(PROIDENTITY_FORCE_UPDATE=1 timeout 1500 proidentity update 2>&1 </dev/null)"
  code=$?
  is "$tag: and the next update works" eval '[ "$code" = 0 ] && answers && [ "$(running)" = "proidentity-db proidentity-server " ]'
  kill "$other"
  started="$(docker inspect -f '{{.State.StartedAt}}' proidentity-server)"
  run proidentity remote on
  is "$tag: remote on: relay, tunnel and guard come, and the server isn't started anew" eval '[ "$code" = 0 ] && [ "$(running)" = "docker-guard-1 docker-relay-1 docker-tunnel-1 proidentity-db proidentity-server " ] && [ "$(docker inspect -f "{{.State.StartedAt}}" proidentity-server)" = "$started" ]'
  run proidentity remote off
  is "$tag: remote off takes them away" eval '[ "$code" = 0 ] && [ "$(running)" = "proidentity-db proidentity-server " ]'
  run proidentity restart
  is "$tag: also after a restart" eval '[ "$code" = 0 ] && [ "$(running)" = "proidentity-db proidentity-server " ]'
  client_off
done

echo "== $passed passed, $failed failed"
[ "$failed" = 0 ]
