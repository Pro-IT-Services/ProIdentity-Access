#!/usr/bin/env bash
# Updates real published servers, with data in them, to a release of tools/testrelease, as their admins do it:
#
#   from-old.sh RELEASES VERSION README GUIDE OLD...
#
# RELEASES has VERSION. Each OLD is the folder of one published version, with its package and its list of checksums. README is the one of the
# public repository, GUIDE is docs/update.md: their commands are run as they stand there. Every version is updated three times: with the line
# of the README, after a backup with the line of the release notes; with the updater that it has itself; and with one that is broken off in the
# middle. Then it goes back to the old version, as the guide says it. It needs root, systemd and apt, and changes the machine for good: only
# for machines that are set back afterwards.
set -u
releases="$(realpath "$1")" version="$2" readme="$(realpath "$3")" guide="$(realpath "$4")"
shift 4
tools="$(cd "$(dirname "$0")" && pwd)"
. "$tools/machine.sh"
. "$tools/vpn.sh"
line="$(sed -n 's/\\|/|/g; s/^.*`\(curl [^`]* sh -s update\)`.*$/\1/p' "$readme" | head -n 1)"
[ -n "$line" ] || { echo "the README has no line for an update" >&2; exit 1; }

prepare_machine
apt-get -o DPkg::Lock::Timeout=300 install -y -qq jq wireguard-tools nginx iputils-ping >/dev/null 2>&1

front

# What has to be the same afterwards: people, servers with their keys, resources, rights and settings.
data() {
  mariadb -N proidentity -e "
    SELECT 'user', id, username, email, is_admin, is_active, password_hash, totp_enabled, totp_secret FROM users ORDER BY id;
    SELECT 'server', id, name, endpoint, port, interface_name, subnet, public_key FROM wg_servers ORDER BY id;
    SELECT 'resource', id, name, ip_address, ports FROM resources ORDER BY id;
    SELECT 'access', user_id, server_id, bundle_id FROM user_bundle_access ORDER BY 2, 3, 4;" 2>&1
  # The rest line by line, without what counts the visits.
  mariadb-dump $rows proidentity $tables 2>&1
}
tunnels() { for i in wg0 wg1; do echo "$i $(wg show "$i" public-key) $(wg show "$i" listen-port) $(ip -o -4 addr show "$i" | awk '{ print $4 }')"; done; }
listens_at() { ss -Hltnp "sport = :$1" | grep -q proidentity; } # the stand-in for GitHub has 443

# good WAY: all of it is there, and works.
good() {
  is "$1: version $version runs" eval 'answers && [ "$("$opt/bin/proidentity" release-check --version | sed -n "s/^Version: //p")" = "$version" ]'
  is "$1: people, servers, keys, resources and rights are the same" eval '[ -n "$data" ] && [ "$(data)" = "$data" ]'
  is "$1: both VPN servers are up with their keys, ports and addresses" [ "$(tunnels)" = "$tunnels" ]
  is "$1: people and admin sign in as before, and connect" eval 'token="$(sign_in anna Test-4711-anna)" && [ "$(as "$token" GET /servers | jq length)" = 2 ] && session "$token" "$(mariadb -N proidentity -e "SELECT id FROM wg_servers WHERE interface_name = \"wg0\"")" "$work/k" >/dev/null && [ -n "$(admin_token)" ]'
  is "$1: 2FA, role, profiles, alerts and dashboard are there" has_more
  # A server that stops ends all connections, also when it is updated.
  client_off
  client_on anna Test-4711-anna
  is "$1: the computer connects once more" client_reaches 20
  is "$1: sign-in through Nginx" through_nginx
  is "$1: the network reaches nothing new" eval '[ "$(opens)" = "$opens" ] || { diff <(echo "$opens") <(opens); false; }'
  is "$1: the secrets are encrypted, and the key fits" eval '"$opt/bin/proidentity" storage-key check >/dev/null && [ -z "$(mariadb -N proidentity -e "SELECT id FROM wg_servers WHERE private_key NOT LIKE \"enc:v1:%\"")" ]'
  is "$1: remote management is there and off" eval 'proidentity status | grep -qi "remote management.*off" && ! listens_at 7443 && ! listens_at 443'
  is "$1: the command proidentity makes a backup" eval 'proidentity backup "$work/after" >/dev/null && rm -r "$work/after"'
}

# again: the old server once more, with a computer that is connected.
again() {
  rm -rf /var/lib/proidentity /var/backups/proidentity
  for i in wg0 wg1; do ip link del "$i" 2>/dev/null; done
  server "with-$was"
  publish "$releases/v$version" "$version"
  client_on anna Test-4711-anna
  client_reaches 20 || echo "      the computer has no connection before the update"
}

for old in "$@"; do
  old="$(realpath "$old")"
  was="$(basename "$old"/ProIdentity-Access-Server-*-linux-amd64.tar.gz -linux-amd64.tar.gz)"
  was="${was#ProIdentity-Access-Server-}"
  rm -rf /var/lib/proidentity /var/backups/proidentity
  for i in wg0 wg1; do ip link del "$i" 2>/dev/null; done
  old_server "$old" "old-$was" >/dev/null
  answers || { echo "FAIL  $was doesn't start"; failed=$((failed + 1)); continue; }
  course
  more
  data="$(data)" tunnels="$(tunnels)" opens="$(opens)"
  save "with-$was"
  answers
  client_on anna Test-4711-anna
  is "$was: before the update a computer is connected, and everything is there" eval 'client_reaches 20 && has_more'

  publish "$releases/v$version" "$version"
  run bash -c "$(printf '%s' "$line" | sed 's/update$/backup/')"
  made="$(ls /var/backups/proidentity/*.tar.gz 2>/dev/null)"
  is "$was: a backup before the update" eval '[ "$code" = 0 ] && [ -f "$made" ]'
  run bash -c "$line"
  is "$was: one line updates it" [ "$code" = 0 ]
  good "$was, one line"
  if [ -f "$made" ]; then # what is in it now is what the new version has made of it
    mariadb proidentity -e "UPDATE users SET email = 'changed@example.com' WHERE username = 'anna'"
    run proidentity restore "$made"
    if [ "$code" = 0 ]; then
      is "$was: its backup comes back into the new version" eval 'answers && [ "$(data)" = "$data" ]'
    else
      is "$was: its backup doesn't fit any more, and the server from before runs on" eval 'says "The server runs as before, with its own data" && answers && [ -n "$(mariadb -N proidentity -e "SELECT id FROM users WHERE email = \"changed@example.com\"")" ]'
      printf '%s\n' "$said" | tail -n 8 | sed 's/^/        /'
    fi
  fi

  client_off
  again
  if [ -f "$opt/update-release.sh" ]; then
    run "$opt/update-release.sh"
    is "$was: its own updater" [ "$code" = 0 ]
    good "$was, own updater"
  else
    echo "      $was has no updater of its own"
  fi
  client_off

  # The connection to the machine is lost while the old service stops, and then somebody stops the second try with Ctrl+C.
  again
  run bash -c "$(printf '%s' "$line" | sed 's/update$/backup/')"
  made="$(ls /var/backups/proidentity/*.tar.gz)"
  printf '%s\n' "$line" > "$work/line"
  mkdir -p /etc/systemd/system/proidentity.service.d
  printf '[Service]\nExecStop=/bin/sleep 4\n' > /etc/systemd/system/proidentity.service.d/slow.conf
  systemctl daemon-reload
  python3 "$tools/breakoff.py" hangup deactivating bash "$work/line" > "$work/first" 2>&1
  for _ in $(seq 120); do [ "$(cat "$opt/VERSION" 2>/dev/null)" != "$version" ] || break; sleep 1; done
  flock -w 180 /run/proidentity-update.lock true
  rm -r /etc/systemd/system/proidentity.service.d
  systemctl daemon-reload
  said="$(cat "$work/first")"
  good "$was, connection lost in the middle"
  client_off

  # Back to the old version, as docs/update.md says it.
  tr -d '\r' < "$guide" | sed -n '/^\*\*Back to 0.7.39 or 0.7.40/,/^FILE is/p' | sed -n '/^```sh$/,/^```$/p' | grep -v '^```' | sed "s|FILE|$made|" > "$work/back"
  [ -s "$work/back" ] || { echo "the guide has no commands for the way back" >&2; exit 1; }
  run bash "$work/back"
  is "$was: back to it with program and backup" eval '[ "$code" = 0 ] && answers && [ "$(cat "$opt/VERSION")" = "$was" ] && [ "$(data)" = "$data" ] && has_more'
  run bash -c "$line"
  is "$was: and forward again" [ "$code" = 0 ]
  is "$was: with all of it" eval 'answers && [ "$(data)" = "$data" ] && has_more'
done

echo "== $passed passed, $failed failed"
[ "$failed" = 0 ]
