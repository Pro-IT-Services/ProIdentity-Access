#!/usr/bin/env bash
# Remote management through a real WireGuard connection, with no resource for it:
#
#   over-vpn.sh SOURCE PROGRAMS
#
# SOURCE is this source. PROGRAMS has the server ("proidentity", cmd/server with the tags remote,lab,softkey), "lab"
# (remote/cmd/lab, softkey) and "agent" (remote/cmd/agent, softkey,lab,relsigtest), and may have "agent-0.8.0", the same of that
# version. ONLY="name name" runs some parts, STOP=1 ends with the first failure. DOCKER=1: the server runs in containers. Docker
# with Compose 2 is there then, and SOURCE is as after "git pull".
#
# It needs root, systemd and apt, and changes the machine for good: only for machines that are set back afterwards.
set -u

source="$(realpath "$1")"
programs="$(realpath "$2")"
. "$source/tools/testrelease/vpn.sh"
work="/srv/over-vpn"
opt="/opt/proidentity"
env_file="/etc/proidentity/proidentity.env"
docker="${DOCKER:-}"
[ -z "$docker" ] || env_file="$source/docker/.env"
server="10.99.0.1" # the server for everybody outside the VPN
office="10.77.0.1" # its address in the local network. From outside only the VPN leads there
web="https://$server"
passed=0
failed=0
said=""
mkdir -p "$work"

run() {
  said="$("$@" 2>&1 </dev/null)"
  code=$?
}
says() { printf '%s\n' "$said" | tr '\n' ' ' | grep -Eq -- "$1"; }
is() {
  what="$1"
  shift
  if "$@"; then
    passed=$((passed + 1))
    echo "ok    $what"
  else
    failed=$((failed + 1))
    echo "FAIL  $what"
    printf '%s\n' "$said" | tail -n 12 | sed 's/^/        /'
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
answers() { until_true 60 curl -fsS -o /dev/null "$api/info" 2>/dev/null; }
if [ -n "$docker" ]; then
  in_server() { docker exec proidentity-server "$@"; }
  remote() { in_server /app/proidentity remote "$@"; }
  restarts() { docker restart -t 20 proidentity-server >/dev/null; }
  sql() { docker exec -i proidentity-db sh -c 'mariadb -uroot -p"$MARIADB_ROOT_PASSWORD" "$MARIADB_DATABASE"' <<< "$1"; }
else
  in_server() { "$@"; }
  remote() { "$opt/bin/proidentity" remote "$@"; }
  restarts() { systemctl restart proidentity; }
  sql() { mariadb proidentity <<< "$1"; }
fi

# --- the machine and the people in the VPN -----------------------------------------------------

prepare() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o DPkg::Lock::Timeout=300 update -qq >/dev/null
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq openssl curl iptables python3 jq wireguard-tools iproute2 iputils-ping netcat-openbsd >/dev/null 2>&1 || exit 1
  ip link add lan0 type dummy
  ip addr add "$office/24" dev lan0
  ip link set lan0 up
  "server_$1"
  answers || exit 1
}

server_in_docker() {
  "$source/docker/host-prep.sh" >"$work/prepare" 2>&1
  mkdir -p "$source/bin"
  install -m 755 "$programs/proidentity" "$source/bin/proidentity"
  sed -i '/^bin$/d' "$source/.dockerignore"
  sh -c '. "$0" && ensure_env' "$source/docker/common.sh" >/dev/null
  printf 'PROIDENTITY_PROGRAM=release\nPROIDENTITY_GO_TAGS=remote,lab,softkey\nPROIDENTITY_REMOTE_BIND=%s\n' "$office" >> "$env_file"
  "$source/docker/up.sh" >>"$work/prepare" 2>&1 || { tail -n 30 "$work/prepare"; exit 1; }
  answers
  (umask 077 && admin_password > "$work/password.admin")
  in_server cat /var/lib/proidentity/https.pem | openssl x509 -out "$work/web.crt"
}

server_with_systemd() {
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq mariadb-server >/dev/null 2>&1 || exit 1
  systemctl start mariadb
  mkdir -p "$opt/bin" "$opt/agents" /etc/proidentity
  install -m 755 "$programs/proidentity" "$opt/bin/proidentity"
  cp -r "$source/migrations" "$opt/"
  cp "$source/config.example.yaml" /etc/proidentity/config.yaml
  cp "$source/systemd/proidentity.service" /etc/systemd/system/
  mariadb -e "CREATE DATABASE proidentity CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
    CREATE USER 'proidentity'@'localhost' IDENTIFIED BY 'testpw'; GRANT ALL ON proidentity.* TO 'proidentity'@'localhost'"
  (umask 077 && head -c 18 /dev/urandom | base64 | tr -d '/+=\n' > "$work/password.admin")
  cat > "$env_file" <<ENV
PROIDENTITY_DATABASE_DSN=proidentity:testpw@tcp(127.0.0.1:3306)/proidentity
PROIDENTITY_JWT_SECRET=$(head -c 40 /dev/urandom | base64 | tr -d '/+=\n')
PROIDENTITY_HTTPS_PORT=443
WG_ADMIN_PASS=$(cat "$work/password.admin")
ENV
  systemctl daemon-reload
  systemctl start proidentity
  answers
  openssl x509 -in /etc/proidentity/https.pem -out "$work/web.crt"
}

# home NAME NUMBER: a computer in a network of its own, which sees only the server.
home() {
  ip netns add "$1"
  ip link add "$1-out" type veth peer name home netns "$1"
  ip addr add "10.99.$2.1/24" dev "$1-out"
  ip link set "$1-out" up
  ip -n "$1" addr add "10.99.$2.2/24" dev home
  ip -n "$1" link set home up
  ip -n "$1" link set lo up
  ip -n "$1" route add "$server/32" via "10.99.$2.1" 2>/dev/null
  mkdir -p "/etc/netns/$1"
}
at() { ip netns exec "$@"; }

# vpn_off HOME ... vpn HOME USERNAME [SERVER-ID]: the VPN of this computer, as the Access app of this person makes it.
vpn_off() {
  [ ! -e "$work/$1.keeper" ] || kill "$(cat "$work/$1.keeper")" 2>/dev/null
  rm -f "$work/$1.keeper"
  ip -n "$1" link del vpn0 2>/dev/null
  [ ! -e "$work/$1.session" ] || as "$(sign_in "$(cat "$work/$1.user")" "$(cat "$work/password.$(cat "$work/$1.user")")")" DELETE "/sessions/$(cat "$work/$1.session")" >/dev/null 2>&1
  rm -f "$work/$1.session"
}
vpn() {
  vpn_off "$1"
  token="$(sign_in "$2" "$(cat "$work/password.$2")")"
  (umask 077 && wg genkey > "$work/$1.key")
  answer="$(at "$1" curl -fsSk "$web/api/v1/sessions" -H "Authorization: Bearer $token" -H 'Content-Type: application/json' -d "{\"server_id\":\"${3:-$one}\",\"client_public_key\":\"$(wg pubkey < "$work/$1.key")\"}")"
  echo "$2" > "$work/$1.user"
  echo "$answer" | jq -r .session_id > "$work/$1.session"
  echo "$answer" | jq -r .wg_config > "$work/$1.conf"
  sed -n '/^\[Peer\]/,$p' "$work/$1.conf" > "$work/$1.peer"
  ip -n "$1" link add vpn0 type wireguard
  at "$1" wg setconf vpn0 "$work/$1.peer"
  at "$1" wg set vpn0 private-key "$work/$1.key"
  ip -n "$1" addr add "$(sed -n 's/^Address = //p' "$work/$1.conf")" dev vpn0
  ip -n "$1" link set vpn0 up
  for net in $(sed -n 's/^AllowedIPs = //p' "$work/$1.conf" | tr -d ','); do ip -n "$1" route replace "$net" dev vpn0; done
  (while :; do as "$token" POST "/sessions/$(cat "$work/$1.session")/keepalive" >/dev/null 2>&1; sleep 20; done) &
  echo $! > "$work/$1.keeper"
  until_true 10 at "$1" ping -c 1 -W 1 -q "${4:-10.8.0.1}" >/dev/null
}
opens() { at "$1" nc -z -w 3 "$2" "${3:-7443}" 2>/dev/null; }
stays_shut() { ! opens "$@"; }
rules() { in_server iptables -S | grep -- '--dport 7443'; }
address_of() { sed -n 's|^Address = \(.*\)/32|\1|p' "$work/$1.conf"; }

person() { # NAME: somebody who may use the VPN and nothing else
  echo "Test-4711-$1" > "$work/password.$1"
  id="$(as "$admin" POST /admin/users "{\"username\":\"$1\",\"email\":\"$1@example.com\",\"password\":\"Test-4711-$1\"}" | jq -r .id)"
  as "$admin" POST "/admin/users/$id/servers" "{\"server_id\":\"$one\"}" >/dev/null
  echo "$id"
}
lab() { # USERNAME WORD ...: this person's Access app. It isn't in the VPN: it only changes rights here
  user="$1" word="$2"
  shift 2
  "$programs/lab" "$word" -server "$web" -ca "$work/web.crt" -user "$user" -password "$work/password.$user" -keys "$work/keys.$user" "$@"
}
set_up() {
  until_true 30 remote status >/dev/null 2>&1
  remote lab on "$office" >/dev/null || return 1
  run lab admin setup
  remote confirm "$(printf '%s\n' "$said" | sed -n 's/.*remote confirm //p')" >/dev/null && until_true 20 eval 'remote status | grep -q "10.8.0.1:7443"'
}

# --- the parts ---------------------------------------------------------------------------------

part_people() {
  is "off: nobody reaches the port, and no rule names it" eval 'stays_shut anna 10.8.0.1 && [ -z "$(rules)" ]'
  is "remote management is set up" set_up
  is "somebody with rights reaches it at the server's address in the VPN" until_true 5 opens anna 10.8.0.1
  [ -n "$docker" ] || is "and at the one in the local network, if the VPN leads there" opens anna "$office"
  is "but no other port of the server" eval 'stays_shut anna 10.8.0.1 8080 && stays_shut anna 10.8.0.1 7444 && stays_shut anna "$office" 22'
  is "the relay answers there, and the app works" eval 'run at anna "$programs/lab" admin -server "$web" -ca "$work/web.crt" -password "$work/password.admin" -keys "$work/keys.admin"; [ "$code" = 0 ]'
  is "somebody without rights doesn't reach it" eval 'stays_shut bert 10.8.0.1 && stays_shut bert "$office"'
  is "and has no rule for it" eval '! rules | grep -q "$(address_of bert)/32"'
  # A new computer has no certificate yet. It finds there what everybody finds on 443, and nothing else.
  home cara 5
  ip -n cara route add "$office/32" via 10.99.5.1
  is "a new computer in the local network gets an answer there" eval '[ "$(page_at cara "$office" remote/agent/release)" != 000 ] && [ "$(page_at cara "$office" remote/agent/release)" != 404 ]'
  is "and one that its owner has connected over the VPN" eval '[ "$(page_at anna 10.8.0.1 remote/agent/release)" != 000 ]'
  is "but nothing of the panel" eval '[ "$(page_at cara "$office" info) $(page_at cara "$office" remote/status) $(page_at anna 10.8.0.1 info)" = "404 404 404" ]'
}
page_at() { at "$1" curl -sk -m 5 -o /dev/null -w '%{http_code}' "https://$2:7443/api/v1/$3"; }

# twice: a new person with a key needs a second yes, here of the same admin.
twice() {
  run lab admin admin
  run lab admin admin agree "$(printf '%s\n' "$said" | sed -n 's/^change \([0-9]*\) waits.*/\1/p')"
  [ "$code" = 0 ]
}

part_changes() {
  is "a right given: it counts at once" eval 'lab admin admin invite bert >/dev/null && until_true 3 opens bert 10.8.0.1'
  run lab bert admin register
  is "invited, the person registers a key and is let in" eval 'run lab admin admin let-in "$(printf "%s\n" "$said" | sed -n "s/^code of this security key: //p")" && twice && opens bert 10.8.0.1'
  is "taken out: it is closed at once" eval 'run lab admin admin take-out bert; until_true 3 stays_shut bert 10.8.0.1'
  is "somebody else becomes a full admin" eval 'as "$admin" PUT "/admin/users/$bert" "{\"is_admin\":true,\"admin_password\":\"$(cat "$work/password.admin")\"}" >/dev/null && until_true 3 opens bert 10.8.0.1'
  is "and is none any more" eval 'as "$admin" PUT "/admin/users/$bert" "{\"is_admin\":false,\"admin_password\":\"$(cat "$work/password.admin")\"}" >/dev/null && until_true 3 stays_shut bert 10.8.0.1'
  remote off >/dev/null
  is "switched off: closed at once, and no rule is left" eval 'until_true 3 stays_shut anna 10.8.0.1 && until_true 3 eval "said=\"\$(rules)\"; [ -z \"\$said\" ]"'
  remote lab on "$office" >/dev/null
  is "switched on again: open for the same people" eval 'until_true 5 opens anna 10.8.0.1 && stays_shut bert 10.8.0.1'
  in_server iptables -F
  is "somebody clears the firewall: everything comes back by itself" eval 'until_true 25 eval "rules | grep -q \"\$(address_of anna)/32\"" && opens anna 10.8.0.1 && stays_shut bert 10.8.0.1'
  restarts
  answers
  is "after a start of the server nobody has a rule before connecting" [ -z "$(rules)" ]
  # At the same moment as the start of remote management, which takes longer than that of the VPN.
  vpn anna admin
  is "connected again right after the start: open" until_true 20 opens anna 10.8.0.1
  vpn bert bert
}

part_resource() { # somebody has helped himself with one meanwhile
  resource="$(as "$admin" POST /admin/resources '{"name":"remote","ip_address":"10.8.0.1","type":"host","ports":"7443"}' | jq -r .id)"
  bundle="$(as "$admin" POST /admin/resource-groups '{"name":"remote"}' | jq -r .id)"
  as "$admin" POST "/admin/resource-groups/$bundle/resources" "{\"resource_id\":\"$resource\"}" >/dev/null
  as "$admin" POST "/admin/servers/$one/bundles" "{\"bundle_id\":\"$bundle\"}" >/dev/null
  me="$(as "$admin" GET /admin/users | jq -r '.[] | select(.username == "admin").id')"
  for u in "$me" "$bert"; do as "$admin" POST "/admin/users/$u/servers/$one/bundles" "{\"bundle_id\":\"$bundle\"}" >/dev/null; done
  is "a resource for the port still opens it, also for people without rights" eval 'until_true 5 opens anna 10.8.0.1 && opens bert 10.8.0.1'
  for u in "$me" "$bert"; do as "$admin" DELETE "/admin/users/$u/servers/$one/bundles/$bundle" >/dev/null; done
  is "without the resource it is as before" eval 'opens anna 10.8.0.1 && stays_shut bert 10.8.0.1'
}

# waits_in_app: the short code of the computer that waits.
waits_in_app() {
  run lab admin admin
  code_of_new="$(printf '%s\n' "$said" | sed -n 's/^device waits: \([^ ]*\) .*/\1/p')"
  [ -n "$code_of_new" ]
}
agent_says() {
  said="$(at bert /opt/proidentity-agent/bin/agent status 2>&1)"
  says "$1"
}
# computer PROGRAM NAME: bert's computer gets the agent and is let in.
computer() {
  getent passwd proidentity-agent >/dev/null || useradd --system --user-group --home-dir /var/lib/proidentity-agent --no-create-home --shell /usr/sbin/nologin proidentity-agent
  line="$(lab admin admin line | sed -n 's/^curl .* //p')"
  mkdir -p /opt/proidentity-agent
  cp "$1" /opt/proidentity-agent/new
  run ip netns exec bert sh -c "printf '%s\n' $line | /opt/proidentity-agent/new setup $web -"
  [ "$code" = 0 ] || return 1
  cp "$source/remote/installer/unix/proidentity-agent.service" /etc/systemd/system/
  mkdir -p /etc/systemd/system/proidentity-agent.service.d
  printf '[Service]\nNetworkNamespacePath=/run/netns/bert\n' > /etc/systemd/system/proidentity-agent.service.d/home.conf
  systemctl daemon-reload
  systemctl start proidentity-agent
  until_true 30 waits_in_app || return 1
  run lab admin admin add "$code_of_new" "$2"
  [ "$code" = 0 ] || return 1
  until_true 15 hears_of_it # it asks every 10 seconds whether somebody has let it in
}
hears_of_it() { ! agent_says "State +waiting"; }
computer_gone() {
  systemctl stop proidentity-agent
  rm -rf /opt/proidentity-agent /var/lib/proidentity-agent
}

part_computer() {
  vpn_off bert
  is "a computer gets the agent, and somebody lets it in" computer "$programs/agent" PC-BERT
  sleep 3
  is "without the VPN it reaches the server only on 443" eval '! agent_says "State +connected"'
  vpn bert bert
  is "its person has no right to remote management, and connects the VPN: the agent is connected at once" until_true 8 agent_says "State +connected"
  is "that is one rule for each address of the relay, with TCP only" [ "$(rules | grep "$(address_of bert)/32" | grep -c -- "-p tcp")" = "${docker:-2}" ]
  vpn_off bert
  vpn bert bert
  is "the VPN connected anew: again" until_true 45 agent_says "State +connected"
  run lab admin admin remove PC-BERT
  is "the computer removed: closed as soon as it has read that, after 3 seconds" until_true 6 stays_shut bert 10.8.0.1
  computer_gone
}

part_old_agent() {
  [ -e "$programs/agent-0.8.0" ] || return 0
  vpn_off bert
  is "a computer with the agent of 0.8.0" computer "$programs/agent-0.8.0" PC-OLD
  vpn bert bert
  is "asks on 443 past the VPN: nobody knows for certain where it is, so it stays shut" eval 'sleep 15; stays_shut bert 10.8.0.1'
  # Now its way to 443 leads through the VPN, as in a company where the web page is a resource.
  through="$(as "$admin" POST /admin/resources "{\"name\":\"through\",\"ip_address\":\"$server\",\"type\":\"host\",\"ports\":\"443\"}" | jq -r .id)"
  as "$admin" POST "/admin/resource-groups/$pages/resources" "{\"resource_id\":\"$through\"}" >/dev/null
  at bert wg set vpn0 peer "$(sed -n 's/^PublicKey = //p' "$work/bert.conf")" allowed-ips "10.8.0.0/24,$office/32,$server/32"
  ip -n bert route add "$server/32" dev vpn0 src "$(address_of bert)" table 7
  ip -n bert rule add to "$server" ipproto tcp lookup 7
  systemctl restart proidentity-agent
  is "asks on 443 through the VPN: that is certain, and it is connected" until_true 30 agent_says "State +connected"
  ip -n bert rule del to "$server" ipproto tcp lookup 7
  as "$admin" DELETE "/admin/resources/$through" >/dev/null
  computer_gone
  run lab admin admin remove PC-OLD
}

part_trouble() {
  until_true 5 opens anna 10.8.0.1
  systemctl stop proidentity-relay
  nc -lk 10.8.0.1 7443 >/dev/null 2>&1 </dev/null &
  other=$!
  is "the relay doesn't run, and another program has taken its port: shut" eval 'until_true 5 nc -z 10.8.0.1 7443 && until_true 3 stays_shut anna 10.8.0.1 && [ -z "$(rules)" ]'
  kill "$other"
  systemctl start proidentity-relay
  is "the relay runs again: open" until_true 30 opens anna 10.8.0.1
  systemctl stop mariadb
  remote off >/dev/null
  sleep 3
  systemctl start mariadb
  is "switched off while the database starts anew: no rule is left" until_true 30 eval 'said="$(rules)"; [ -z "$said" ]'
  answers
  remote lab on "$office" >/dev/null
  is "switched on again: open" until_true 20 opens anna 10.8.0.1
}

part_servers() {
  two="$(as "$admin" POST /admin/servers "{\"name\":\"two\",\"endpoint\":\"$server\",\"port\":51821,\"interface_name\":\"wg7\",\"subnet\":\"10.9.0.0/24\"}" | jq -r .id)"
  as "$admin" POST "/admin/users/$bert/servers" "{\"server_id\":\"$two\"}" >/dev/null
  vpn anna admin "$two" 10.9.0.1
  vpn bert bert "$two" 10.9.0.1
  is "a new VPN server: open there, too" until_true 20 opens anna 10.9.0.1
  is "and shut for people without rights" stays_shut bert 10.9.0.1
  # Older versions let an admin choose any name for the interface.
  sql "UPDATE wg_servers SET interface_name='tun7' WHERE id='$two'"
  [ -n "$docker" ] || ip link del wg7
  restarts
  answers
  vpn anna admin "$two" 10.9.0.1
  vpn bert bert "$two" 10.9.0.1
  is "an interface with an older name, tun7: open there, too" until_true 20 opens anna 10.9.0.1
  is "and shut for people without rights there" stays_shut bert 10.9.0.1
  vpn anna admin
  vpn bert bert
}

part_blocked() {
  lab admin admin invite bert >/dev/null
  is "invited once more: open" until_true 3 opens bert 10.8.0.1
  its="$(address_of bert)"
  as "$admin" PUT "/admin/users/$bert" "{\"is_active\":false,\"admin_password\":\"$(cat "$work/password.admin")\"}" >/dev/null
  is "blocked: shut, and no rule is left" eval 'until_true 3 stays_shut bert 10.8.0.1 && ! rules | grep -q "$its/32"'
}

if [ -n "$docker" ]; then prepare in_docker; else prepare with_systemd; fi
echo "== $(. /etc/os-release; echo "$PRETTY_NAME"), $(iptables -V)${docker:+, $(docker --version)}"
admin="$(admin_token)"
one="$(as "$admin" POST /admin/servers "{\"name\":\"one\",\"endpoint\":\"$server\",\"port\":51820,\"interface_name\":\"wg0\",\"subnet\":\"10.8.0.0/24\"}" | jq -r .id)"
bert="$(person bert)"
# Everybody may open the web page of the server in the local network, so the VPN leads there.
page="$(as "$admin" POST /admin/resources "{\"name\":\"page\",\"ip_address\":\"$office\",\"type\":\"host\",\"ports\":\"443\"}" | jq -r .id)"
pages="$(as "$admin" POST /admin/resource-groups '{"name":"pages"}' | jq -r .id)"
as "$admin" POST "/admin/resource-groups/$pages/resources" "{\"resource_id\":\"$page\"}" >/dev/null
as "$admin" POST "/admin/servers/$one/bundles" "{\"bundle_id\":\"$pages\"}" >/dev/null
for u in "$(as "$admin" GET /admin/users | jq -r '.[] | select(.username == "admin").id')" "$bert"; do as "$admin" POST "/admin/users/$u/servers/$one/bundles" "{\"bundle_id\":\"$pages\"}" >/dev/null; done
home anna 0
home bert 1
trap 'for h in anna bert; do kill "$(cat "$work/$h.keeper")" 2>/dev/null; done' EXIT
vpn anna admin
vpn bert bert
for h in anna bert; do
  run at $h ping -c 3 -i 0.3 10.8.0.1
  is "$h has a VPN connection" says "ttl="
done
[ -n "$docker" ] || more="old_agent trouble"
for part in ${ONLY:-people changes resource computer ${more:-} servers blocked}; do
  echo "-- $part"
  [ "$part" = people ] || [ -d "$work/keys.admin" ] || set_up
  "part_$part"
done
echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
