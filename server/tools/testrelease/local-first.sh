#!/usr/bin/env bash
# Computers find their server in the local network first, and its web address only if they have to:
#
#   local-first.sh SOURCE PROGRAMS
#
# The server stands behind an Nginx on another address, and its own web port is closed for everybody else. SOURCE is this source. PROGRAMS has
# "proidentity" (cmd/server with the tags remote,lab,softkey,relsigtest), "lab" (remote/cmd/lab, softkey), "agents-0.9.1" and "agents-0.9.2" (folders
# "agents" signed with the test keys, whose Linux agent has the tags softkey,lab,relsigtest), and the same of 0.8.0: "proidentity-0.8.0",
# "agent-0.8.0", "agents-0.8.0". ONLY="name name" runs some parts, STOP=1 ends with the first failure.
#
# It needs root, systemd and apt, and changes the machine for good: only for machines that are set back afterwards.
set -u

source="$(realpath "$1")"
programs="$(realpath "$2")"
. "$source/tools/testrelease/vpn.sh"
work="/srv/local-first"
opt="/opt/proidentity"
env_file="/etc/proidentity/proidentity.env"
server="10.77.0.1" # in the local network
proxy="10.98.0.2"  # the web address, for everybody. Nginx has it, and reaches the server in the local network
web="https://$proxy"
domain="https://vpn.example.com"
passed=0
failed=0
said=""
mkdir -p "$work"
echo "answers something else" > "$work/guest.does"

run() {
  said="$("$@" 2>&1 </dev/null)"
  code=$?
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
    printf '%s\n' "$said" | tail -n 12 | cut -c 1-300 | sed 's/^/        /'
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
at() { ip netns exec "$@"; }
remote() { "$opt/bin/proidentity" remote "$@"; }
# panel TOKEN METHOD PATH [JSON]: a full admin in a browser, at the domain
panel() { curl -fs -X "$2" "$api/remote$3" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -H "Origin: $domain" -H 'X-Forwarded-Proto: https' ${4:+-d "$4"}; }

# --- the networks: the local one, a hotel with the same addresses, and "the internet" -----------------

network() { # NAME ADDRESS: a bridge of this machine
  ip link add "$1" type bridge
  ip addr add "$2" dev "$1"
  ip link set "$1" up
}
plug() { # COMPUTER NETWORK ADDRESS
  ip link add "$1-$2" type veth peer name "$2" netns "$1"
  ip link set "$1-$2" master "$2" up
  ip -n "$1" addr add "$3" dev "$2"
  ip -n "$1" link set "$2" up
}
computer_here() { ip -n pc link set hotel down; ip -n pc link set lan up; }
computer_in_hotel() { ip -n pc link set lan down; ip -n pc link set hotel up; }

prepare() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o DPkg::Lock::Timeout=300 update -qq >/dev/null
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq openssl curl iptables python3 jq wireguard-tools iproute2 mariadb-server nginx-light sudo >/dev/null 2>&1 || exit 1
  systemctl disable --now nginx >/dev/null 2>&1
  network lan "$server/24"
  network inet "10.98.0.1/24"
  for n in proxy pc guest; do ip netns add "$n"; ip -n "$n" link set lo up; done
  plug proxy lan 10.77.0.2/24
  plug proxy inet "$proxy/24"
  plug pc lan 10.77.0.21/24
  plug pc inet 10.98.0.21/24
  # The hotel is a cable between two computers. Somebody else there has the very address of the server.
  ip link add hotel netns pc type veth peer name hotel netns guest
  ip -n pc addr add 10.77.0.21/24 dev hotel
  ip -n guest addr add "$server/24" dev hotel
  ip -n guest link set hotel up
  computer_here
  # The name of the server leads nowhere: its DNS never answers.
  mkdir -p /etc/netns/pc
  echo "nameserver 10.98.0.99" > /etc/netns/pc/resolv.conf
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/proxy.key" -out "$work/web.crt" -days 9 -subj /CN=vpn.example.com -addext "subjectAltName=DNS:vpn.example.com,IP:$proxy" 2>/dev/null
  cat > "$work/nginx.conf" <<NGINX
pid $work/nginx.pid;
events {}
http {
  access_log $work/web.log;
  error_log $work/web-errors.log;
  client_max_body_size 50m;
  server {
    listen $proxy:443 ssl;
    ssl_certificate $work/web.crt;
    ssl_certificate_key $work/proxy.key;
    location / {
      proxy_pass http://$server:8080;
      proxy_set_header Host \$host;
      proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto https;
    }
  }
}
NGINX
  python3 - "$work" "$opt" <<'PY' &
import http.server, ssl, sys, subprocess, os, ctypes, glob, time
work, opt = sys.argv[1:]
fd = os.open('/run/netns/guest', os.O_RDONLY)
ctypes.CDLL(None, use_errno=True).setns(fd, 0x40000000)
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', work + '/guest.key', '-out', work + '/guest.crt', '-days', '9', '-subj', '/CN=x'], capture_output=True)
class Guest(http.server.BaseHTTPRequestHandler):
    def any(self):
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        open(work + '/guest.log', 'ab').write(self.requestline.encode() + b'\n' + body + b'\n')
        does = open(work + '/guest.does').read().strip()
        if does == 'says nothing' or does == 'gives the script and says nothing' and '/program' in self.path:
            time.sleep(600)
        self.send_response(200); self.end_headers()
        while does == 'says a byte each second':
            self.wfile.write(b' '); time.sleep(1)
        self.wfile.write(open(glob.glob(opt + '/agents/*-unix-setup')[0], 'rb').read() if '/install' in self.path and 'gives the script' in does else b'{}')
    do_GET = do_POST = any
s = http.server.ThreadingHTTPServer(('10.77.0.1', 7443), Guest)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(work + '/guest.crt', work + '/guest.key')
s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
s.handle_error = lambda *a: None # whoever wants no web page
s.serve_forever()
PY
  guest=$!
}
web_on() { at proxy nginx -c "$work/nginx.conf"; }
web_off() { kill "$(cat "$work/nginx.pid")" 2>/dev/null; sleep 0.5; }
web_calls() { grep -c "$1" "$work/web.log" 2>/dev/null; }

# server_with VERSION: a new server with this program, and nothing of an earlier one
server_with() {
  systemctl stop 'proidentity*' 2>/dev/null
  rm -rf "$opt" /etc/proidentity /var/lib/proidentity
  for u in proidentity-relay proidentity-tunnel; do userdel "$u" 2>/dev/null; done
  systemctl start mariadb
  mkdir -p "$opt/bin" /etc/proidentity
  cp -r "$source/migrations" "$opt/"
  cp "$source/config.example.yaml" /etc/proidentity/config.yaml
  cp "$source/systemd/proidentity.service" /etc/systemd/system/
  mariadb -e "DROP DATABASE IF EXISTS proidentity; CREATE DATABASE proidentity CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
    CREATE USER IF NOT EXISTS 'proidentity'@'localhost' IDENTIFIED BY 'testpw'; GRANT ALL ON proidentity.* TO 'proidentity'@'localhost'"
  password="$(head -c 18 /dev/urandom | base64 | tr -d '/+=\n')"
  (umask 077 && printf '%s' "$password" > "$work/password")
  cat > "$env_file" <<ENV
PROIDENTITY_DATABASE_DSN=proidentity:testpw@tcp(127.0.0.1:3306)/proidentity
PROIDENTITY_JWT_SECRET=$(head -c 40 /dev/urandom | base64 | tr -d '/+=\n')
PROIDENTITY_SERVER_HOST=0.0.0.0
PROIDENTITY_TRUSTED_PROXIES=10.77.0.2,127.0.0.1
WG_ADMIN_PASS=$password
ENV
  systemctl daemon-reload
  program "$1"
  rm -rf "$work"/keys.*
  run lab setup
  remote confirm "$(printf '%s\n' "$said" | sed -n 's/.*remote confirm //p')" >/dev/null && until_true 20 eval 'remote status | grep -q "10.77.0.1:7443"'
  admin="$(admin_token)"
  panel "$admin" GET /switch >/dev/null # the page of the switch looks at the agents
}
# program VERSION: this program and its agents, on the server as it is
program() {
  systemctl stop proidentity 2>/dev/null
  case "$1" in 0.8.0) p=proidentity-0.8.0 ;; *) p=proidentity ;; esac
  install -m 755 "$programs/$p" "$opt/bin/proidentity"
  rm -rf "$opt/agents"
  cp -r "$programs/agents-$1" "$opt/agents"
  systemctl start proidentity
  answers || exit 1
  # Only the proxy reaches the web port of the server.
  iptables -C INPUT -p tcp --dport 8080 -j shut 2>/dev/null || { iptables -N shut; iptables -A shut -s 10.77.0.2 -j RETURN; iptables -A shut -i lo -j RETURN; iptables -A shut -j DROP; iptables -I INPUT 1 -p tcp --dport 8080 -j shut; }
  until_true 30 remote status >/dev/null 2>&1
  remote lab on "$server" >/dev/null 2>&1
  until_true 30 eval 'remote status | grep -q "10.77.0.1:7443" || remote status | grep -qi "set up"'
}
lab() { # WORD ...: the admin's Access app, at the web address
  word="$1"
  shift
  "$programs/lab" "$word" -server "$web" -ca "$work/web.crt" -user admin -password "$work/password" -keys "$work/keys.admin" "$@"
}

# --- the computer ------------------------------------------------------------------------------------

agent() { at pc /opt/proidentity-agent/bin/agent "$@"; }
agent_says() {
  said="$(agent status 2>&1)"
  printf '%s\n' "$said" | tr '\n' ' ' | grep -Eq -- "$1"
}
in_its_network() { # the service of the computer runs in its network
  mkdir -p /etc/systemd/system/proidentity-agent.service.d
  printf '[Service]\nNetworkNamespacePath=/run/netns/pc\nBindReadOnlyPaths=/etc/netns/pc/resolv.conf:/etc/resolv.conf\n' > /etc/systemd/system/proidentity-agent.service.d/home.conf
}
computer_gone() {
  systemctl stop proidentity-agent 2>/dev/null
  rm -rf /opt/proidentity-agent /var/lib/proidentity-agent /etc/systemd/system/proidentity-agent.service /usr/local/bin/proidentity-agent
  systemctl daemon-reload
}
# runs LINE: root types it on the computer
runs() {
  in_its_network
  said="$(at pc sh -c "$1" 2>&1 </dev/null)"
}
# sets_up AGENT ADDRESS CODE: without the script
sets_up() {
  computer_gone
  in_its_network
  getent passwd proidentity-agent >/dev/null || useradd --system --user-group --home-dir /var/lib/proidentity-agent --no-create-home --shell /usr/sbin/nologin proidentity-agent
  mkdir -p /opt/proidentity-agent
  install -m 755 "$1" /opt/proidentity-agent/new
  run at pc sh -c "printf '%s\n' '$3' | /opt/proidentity-agent/new setup ${4:-} $2 -"
  [ "$code" = 0 ] || return 1
  cp "$source/remote/installer/unix/proidentity-agent.service" /etc/systemd/system/
  systemctl daemon-reload
  systemctl start proidentity-agent
}
waits_in_app() {
  run lab admin
  code_of_new="$(printf '%s\n' "$said" | sed -n 's/^device waits: \([^ ]*\) .*/\1/p' | head -n 1)"
  [ -n "$code_of_new" ]
}
lets_in() { # NAME
  until_true 20 waits_in_app || return 1
  run lab admin add "$code_of_new" "$1"
  [ "$code" = 0 ]
}
new_line() { line="$(panel "$admin" POST /joins | jq -r .line)"; }
code_in_line() { printf '%s\n' "$line" | sed -n "s/.*'%s\\\\n' \([0-9A-Za-z-]*\) | sudo.*/\1/p"; }

# --- the parts ---------------------------------------------------------------------------------------

# Without a permit, with a domain that leads nowhere, and the proxy switched off: everything goes the local way.
part_line() {
  joins="$(panel "$admin" POST /joins)"
  said="$joins"
  is "without a permit there is a line all the same, without the domain" eval '[ "$(echo "$joins" | jq -r .local_only)" = true ] && ! echo "$joins" | grep -q vpn.example.com && echo "$joins" | grep -q "https://10.77.0.1:7443"'
  line="$(echo "$joins" | jq -r .line)"
  is "the server's own web port is closed for the computer" eval '! at pc curl -s -m 3 -o /dev/null http://10.77.0.1:8080/'
  web_off
  since=$SECONDS
  runs "$line"
  is "the line installs the agent, although the web address doesn't answer" eval 'printf "%s\n" "$said" | grep -q "^Short code"'
  is "it waits after a few seconds" eval 'until_true 5 agent_says "State +waiting"; echo "        after $((SECONDS - since)) s"; agent_says "State +waiting"'
  web_on
  is "somebody lets it in" lets_in PC-1
  web_off
  is "it hears of that in the local network, and is connected" until_true 15 agent_says "State +connected"
  is "the panel says over which way: this test has no real network card" eval 'said="$(panel "$admin" GET /devices)"; [ "$(echo "$said" | jq -r ".devices[0].way")" = vpn ]'
  systemctl restart proidentity-agent
  is "after a new start it is connected at once" until_true 5 agent_says "State +connected"
  is "all the time it has asked nothing at the web address" eval 'said="$(grep "10.98.0.21" "$work/web.log")"; [ -z "$said" ]'
  web_on
}

# The next version comes over the link.
part_update() {
  web_off
  program 0.9.2
  until_true 30 agent_says "State +connected"
  panel "$admin" POST /updates '{"now":true}' >/dev/null
  is "the new version comes over the link" until_true 90 agent_says "Version +0.9.2"
  is "and connects" until_true 20 agent_says "State +connected"
  web_on
}

# The computer moves to a hotel, where somebody else has the address of the server, and comes back.
part_moves() {
  new_line
  is "a computer with a web address and the local ones" sets_up "$programs/agents-0.9.2/agent-0.9.2-linux-amd64" "$web" "$(code_in_line)" -test-server
  is "is let in" lets_in PC-2
  until_true 15 agent_says "State +connected"
  is "is connected in the local network" agent_says "State +connected"
  before="$(web_calls 'agent/ask')"
  rm -f "$work/guest.log"
  computer_in_hotel
  is "in the hotel it asks at the web address" until_true 40 eval '[ "$(web_calls agent/ask)" -gt "$before" ]'
  sleep 5
  said="$(cut -c 1-200 "$work/guest.log")"
  is "whoever has the address of the server there hears that somebody looks for a server, and nothing else" eval '[ -s "$work/guest.log" ] && ! grep -v "^{*}*$" "$work/guest.log" | grep -qv "^GET /api/v1/remote/agent/here?random=[0-9a-f]*&for=[0-9a-f]* HTTP"'
  computer_here
  is "back again it is connected in the local network" until_true 20 agent_says "State +connected"
}

# Somebody types the line in the hotel, and whoever has the address of the server there does what he can to hold it up.
part_strangers() {
  computer_in_hotel
  for does in "answers something else" "says nothing" "says a byte each second" "gives the script and says nothing" "gives the script and another program"; do
    echo "$does" > "$work/guest.does"
    line="$(curl -fs -X POST "$api/remote/joins" -H "Authorization: Bearer $admin" -H "Host: $proxy" -H "Origin: $web" -H 'X-Forwarded-Proto: https' | jq -r .line)"
    computer_gone
    since=$SECONDS
    in_its_network
    said="$(at pc timeout 60 sh -c "$line" 2>&1 </dev/null)"
    is "a stranger who $does: the line installs the agent from the web address" eval 'echo "        after $((SECONDS - since)) s"; printf "%s\n" "$said" | grep -q "^Short code"'
  done
  echo "answers something else" > "$work/guest.does"
  computer_here
  computer_gone
}

# Domains that hold up everybody who waits for them.
part_domains() {
  for how in "a DNS server that never answers" "a dead address" "a web server that takes the call and says nothing"; do
    case "$how" in
    a\ dead*) echo "10.98.0.98 vpn.example.com" > /etc/netns/pc/hosts ;;
    a\ web*)
      echo "10.98.0.1 vpn.example.com" > /etc/netns/pc/hosts
      python3 -c 'import socket, time
s = socket.create_server(("10.98.0.1", 443)); keep = []
while True: keep.append(s.accept())' &
      silent=$!
      ;;
    *) echo "127.0.0.1 localhost" > /etc/netns/pc/hosts ;;
    esac
    new_line
    since=$SECONDS
    is "with $how: set up" sets_up "$programs/agents-0.9.2/agent-0.9.2-linux-amd64" "$domain" "$(code_in_line)"
    is "it waits" eval 'until_true 8 agent_says "State +waiting"; echo "        after $((SECONDS - since)) s"; agent_says "State +waiting"'
    lets_in "PC-$RANDOM"
    is "it is connected" until_true 15 agent_says "State +connected"
  done
  kill "$silent"
  echo "127.0.0.1 localhost" > /etc/netns/pc/hosts
}

part_old_agent() {
  code_of_line="$(lab admin line | sed -n 's/^curl .* //p')"
  is "the agent of 0.8.0 with this server" sets_up "$programs/agent-0.8.0" "$web" "$code_of_line" -test-server
  is "is let in" lets_in PC-OLD
  is "is connected" until_true 20 agent_says "State +connected"
}

part_old_server() {
  server_with 0.8.0
  code_of_line="$(lab admin line | sed -n 's/^curl .* //p')"
  is "this agent with a server of 0.8.0" sets_up "$programs/agents-0.9.1/agent-0.9.1-linux-amd64" "$web" "$code_of_line" -test-server
  is "is let in" lets_in PC-NEW
  is "is connected" until_true 20 agent_says "State +connected"
  systemctl restart proidentity-agent
  is "and again after a new start" until_true 10 agent_says "State +connected"
  computer_gone
}

# As on the owner's server: 0.8.0, a domain without a permit, and a scanner on this machine that never comes. Then the update.
part_scanner() {
  server_with 0.8.0
  # ClamAV isn't needed for joining, and too much for this machine.
  mv /usr/bin/apt-get /usr/bin/apt-get.real
  printf '#!/bin/sh\nexit 0\n' > /usr/bin/apt-get
  chmod 755 /usr/bin/apt-get
  printf '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/clamav-freshclam.service
  systemctl daemon-reload
  as "$admin" POST /admin/users "{\"username\":\"petra\",\"email\":\"petra@example.com\",\"password\":\"Test-4711-petra\",\"is_admin\":true,\"admin_password\":\"$password\"}" >/dev/null
  petra="$(sign_in petra Test-4711-petra)"
  secret="$(as "$petra" POST /auth/totp/setup '{"password":"Test-4711-petra"}' | jq -r .secret)"
  as "$petra" POST /auth/totp/confirm "{\"code\":\"$(code "$secret")\",\"password\":\"Test-4711-petra\"}" >/dev/null
  petra="$(sign_in_2fa petra Test-4711-petra "$secret")"
  echo "$proxy vpn.example.com" >> /etc/hosts # as on a real server, it leads to the proxy
  run panel "$petra" POST /scanner
  is "0.8.0: the scanner is installed" until_true 60 test -x /opt/proidentity-scanner/bin/agent
  is "0.8.0: and never comes" until_true 90 eval 'said="$(panel "$petra" GET /scanner)"; [ "$(echo "$said" | jq -r .state)" = failed ]'
  program 0.9.1
  is "after the update it comes by itself, and waits to be let in" until_true 90 eval 'said="$(panel "$petra" GET /scanner)"; [ "$(echo "$said" | jq -r .state)" = waits ]'
  said="$(cat /opt/proidentity-scanner/order.json)"
  is "it goes to an address of this machine" eval 'printf "%s" "$said" | grep -q "https://10.77.0.1:7443"'
  waits_in_app
  run lab admin add-scanner "$code_of_new" SCANNER
  is "let in, it runs" until_true 30 eval 'said="$(panel "$petra" GET /scanner)"; [ "$(echo "$said" | jq -r .state)" = runs ]'
  sed -i '/vpn.example.com/d' /etc/hosts
  web_off
  systemctl restart proidentity-scanner
  is "without domain, proxy and internet, too" until_true 20 eval 'said="$(panel "$petra" GET /scanner)"; [ "$(echo "$said" | jq -r .state)" = runs ]'
  systemctl stop proidentity-relay
  is "the panel shows its own reason when it can't connect" until_true 60 eval 'said="$(panel "$petra" GET /scanner)"; echo "$said" | jq -r .why | grep -q "doesn.t reach this server"'
  systemctl start proidentity-relay
  web_on
  mv /usr/bin/apt-get.real /usr/bin/apt-get
}

prepare
echo "== $(. /etc/os-release; echo "$PRETTY_NAME"), kernel $(uname -r)"
trap 'kill $guest 2>/dev/null; web_off' EXIT
web_on
server_with 0.9.1
for part in ${ONLY:-line update moves domains old_agent strangers old_server scanner}; do
  echo "-- $part"
  "part_$part"
done
echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
