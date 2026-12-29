#!/usr/bin/env bash
# What the scripts here need of a running server: signing in, and a fixed course with two VPN
# servers and three sessions. They load it with ".". It needs curl, jq, wg and root.

api="http://127.0.0.1:8080/api/v1"

# sign_in USER PASSWORD: prints the token.
sign_in() {
  curl -fsS --retry 60 --retry-connrefused --retry-delay 1 "$api/auth/login" -H 'Content-Type: application/json' -d "{\"username\":\"$1\",\"password\":\"$2\"}" | jq -r .token
}

# as TOKEN METHOD PATH [JSON]
as() {
  curl -fsS -X "$2" "$api$3" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' ${4:+-d "$4"}
}

admin_password() { sed -n 's/^WG_ADMIN_PASS=//p' "${env_file:-/etc/proidentity/proidentity.env}" | tr -d "\"'\r"; }
admin_token() { sign_in admin "$(admin_password)"; }

# session TOKEN SERVER KEY-FILE: starts a session with a new key and prints the answer.
session() {
  (umask 077 && wg genkey > "$3")
  as "$1" POST /sessions "{\"server_id\":\"$2\",\"client_public_key\":\"$(wg pubkey < "$3")\"}"
}

# course: the same on every version of the server. Afterwards the firewall must be the same.
course() {
  keys="$(mktemp -d)"
  admin="$(admin_token)"
  one="$(as "$admin" POST /admin/servers '{"name":"one","endpoint":"10.99.0.1","port":51820,"interface_name":"wg0","subnet":"10.8.0.0/24"}' | jq -r .id)"
  two="$(as "$admin" POST /admin/servers '{"name":"two","endpoint":"10.99.0.1","port":51821,"interface_name":"wg1","subnet":"10.9.0.0/24"}' | jq -r .id)"
  web="$(as "$admin" POST /admin/resources '{"name":"web","ip_address":"192.168.5.10","type":"host","ports":"443,8000-8100"}' | jq -r .id)"
  office="$(as "$admin" POST /admin/resources '{"name":"office","ip_address":"10.1.0.0","type":"network","mask":24}' | jq -r .id)"
  bundle="$(as "$admin" POST /admin/resource-groups '{"name":"all"}' | jq -r .id)"
  for r in "$web" "$office"; do as "$admin" POST "/admin/resource-groups/$bundle/resources" "{\"resource_id\":\"$r\"}" >/dev/null; done
  anna="$(as "$admin" POST /admin/users '{"username":"anna","email":"anna@example.com","password":"Test-4711-anna"}' | jq -r .id)"
  for s in "$one" "$two"; do
    as "$admin" POST "/admin/servers/$s/bundles" "{\"bundle_id\":\"$bundle\"}" >/dev/null
    as "$admin" POST "/admin/users/$anna/servers" "{\"server_id\":\"$s\"}" >/dev/null
    as "$admin" POST "/admin/users/$anna/servers/$s/bundles" "{\"bundle_id\":\"$bundle\"}" >/dev/null
  done
  token="$(sign_in anna Test-4711-anna)"
  session "$token" "$one" "$keys/1" >/dev/null
  session "$token" "$two" "$keys/2" >/dev/null
  session "$admin" "$one" "$keys/3" >/dev/null
  rm -rf "$keys"
}

# code SECRET: the six digits that an authenticator app shows for it now.
code() {
  python3 -c 'import base64,hashlib,hmac,struct,sys,time
s = sys.argv[1]; d = hmac.new(base64.b32decode(s + "=" * (-len(s) % 8)), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
o = d[-1] & 15; print("%06d" % ((struct.unpack(">I", d[o:o+4])[0] & 0x7fffffff) % 1000000))' "$1"
}

# sign_in_2fa USER PASSWORD SECRET: prints the token. A code counts once, so it waits for the next one if it has to.
sign_in_2fa() {
  for _ in 1 2 3 4; do
    curl -fsS "$api/auth/login" -H 'Content-Type: application/json' -d "{\"username\":\"$1\",\"password\":\"$2\",\"totp_code\":\"$(code "$3")\"}" 2>/dev/null | jq -r '.token // empty' | grep . && return 0
    sleep 11
  done
  return 1
}

# more: what a server in use has besides, after course: a person with 2FA and a role, OpenVPN and WireGuard profiles, an imported
# profile, alerts and a dashboard. The secret of the 2FA is in $secret afterwards.
more() {
  admin="$(admin_token)"
  bob="$(as "$admin" POST /admin/users '{"username":"bob","email":"bob@example.com","password":"Test-4711-bob"}' | jq -r .id)"
  role="$(as "$admin" POST /admin/groups '{"name":"helpdesk"}' | jq -r .id)"
  as "$admin" PUT "/admin/groups/$role/permissions" '{"permissions":["sessions.manage","audit.read"]}' >/dev/null
  as "$admin" POST "/admin/users/$bob/groups" "{\"group_id\":\"$role\"}" >/dev/null
  printf 'client\ndev tun\nproto udp\nremote 192.0.2.7 1194\n<ca>\nnot a real one\n</ca>\n' > /tmp/a.ovpn
  printf '[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/32\n\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.8:51820\nAllowedIPs = 10.77.0.0/24\n' "$(wg genkey)" "$(wg genkey | wg pubkey)" > /tmp/a.conf
  for kind in openvpn:ovpn wireguard:conf; do
    profile="$(as "$admin" POST "/admin/${kind%:*}/profiles" "{\"name\":\"${kind%:*} office\",\"config\":\"$(base64 -w0 "/tmp/a.${kind#*:}")\"}" | jq -r .id)"
    as "$admin" POST "/admin/${kind%:*}/profiles/$profile/assignments" "{\"user_id\":\"$bob\"}" >/dev/null
  done
  rm /tmp/a.ovpn /tmp/a.conf
  me="$(as "$admin" GET /admin/users | jq -r '.[] | select(.username == "admin").id')"
  as "$admin" PUT /admin/notifications/recipients "{\"user_ids\":[\"$me\"],\"admin_password\":\"$(admin_password)\"}" >/dev/null
  as "$admin" PUT /admin/notifications/monitoring "{\"user_ids\":[\"$bob\"],\"login\":true,\"connect\":true}" >/dev/null
  board="$(as "$admin" POST /admin/dashboards '{"name":"Start"}' | jq -r .id)"
  as "$admin" POST /admin/dashboard-items "{\"owner_type\":\"dashboard\",\"owner_id\":\"$board\",\"kind\":\"link\",\"title\":\"Intranet\",\"url\":\"https://intranet.example.com\"}" >/dev/null
  as "$admin" PUT "/admin/dashboards/$board/assignments" "{\"user_ids\":[\"$bob\"],\"group_ids\":[]}" >/dev/null
  token="$(sign_in bob Test-4711-bob)"
  as "$token" POST /user/configs "{\"name\":\"home\",\"encrypted_content\":\"$(head -c 200 /dev/urandom | base64 -w0)\"}" >/dev/null
  secret="$(as "$token" POST /auth/totp/setup '{"password":"Test-4711-bob"}' | jq -r .secret)"
  as "$token" POST /auth/totp/confirm "{\"code\":\"$(code "$secret")\",\"password\":\"Test-4711-bob\"}" >/dev/null
}

# has_more: bob signs in with his 2FA, and only with it, and has all of it.
has_more() {
  ! curl -fsS "$api/auth/login" -H 'Content-Type: application/json' -d '{"username":"bob","password":"Test-4711-bob"}' 2>/dev/null | jq -er .token >/dev/null || return 1
  token="$(sign_in_2fa bob Test-4711-bob "$secret")" || return 1
  [ "$(as "$token" GET /openvpn/profiles | jq -r '.[].name')" = "openvpn office" ] &&
    [ "$(as "$token" GET /wireguard/profiles | jq -r '.[].name')" = "wireguard office" ] &&
    [ "$(as "$token" GET /user/configs | jq -r '.[].name')" = home ] &&
    as "$token" GET /dashboards | grep -q intranet.example.com &&
    as "$token" GET /admin/sessions >/dev/null && ! as "$token" GET /admin/users >/dev/null 2>&1 &&
    [ "$(as "$(admin_token)" GET /admin/notifications | jq '[.admins[] | select(.selected)] | length')" = 1 ]
}

# client_on USER PASSWORD: a computer that is connected with the first VPN server, as an app does it: a network of its own, and a sign of
# life every ten seconds.
client_on() {
  pc="$(mktemp -d)"
  ip netns del pc 2>/dev/null # of an earlier try
  ip link del pc0 2>/dev/null
  ip netns add pc && ip link add pc0 type veth peer name pc1 netns pc
  ip addr add 10.99.0.1/24 dev pc0 && ip link set pc0 up
  ip -n pc addr add 10.99.0.2/24 dev pc1 && ip -n pc link set pc1 up && ip -n pc link set lo up
  token="$(sign_in "$1" "$2")"
  session "$token" "$(as "$token" GET /servers | jq -r '.[] | select(.name == "one").id')" "$pc/key" > "$pc/session"
  jq -r .wg_config "$pc/session" | grep -vE '^(PrivateKey|Address|DNS|MTU) *=' | sed "s|^\[Interface\]|&\nPrivateKey = $(cat "$pc/key")|" > "$pc/wg.conf"
  ip -n pc link add tunnel type wireguard
  ip netns exec pc wg setconf tunnel "$pc/wg.conf" && ip -n pc addr add "$(jq -r .assigned_ip "$pc/session")/24" dev tunnel && ip -n pc link set tunnel up
  while curl -sS -m 5 -o /dev/null -X POST "$api/sessions/$(jq -r .session_id "$pc/session")/keepalive" -H "Authorization: Bearer $token" 2>/dev/null || true; do sleep 10; done >/dev/null 2>&1 </dev/null &
  client=$!
}

# client_reaches SECONDS: whether the server's address in the VPN answers within this time.
client_reaches() {
  for _ in $(seq "$1"); do ip netns exec pc ping -c 1 -W 1 10.8.0.1 >/dev/null 2>&1 && return 0; done
  return 1
}

client_off() {
  kill "$client" 2>/dev/null
  ip netns del pc
  ip link del pc0 2>/dev/null
  rm -rf "$pc"
}

# Nginx in front, as docs/reverse-proxy.md says it.
front() {
  rm -f /etc/nginx/sites-enabled/default
  cat > /etc/nginx/sites-enabled/proidentity <<'EOF'
server {
    listen 80;
    server_name vpn.example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Forwarded "";
    }
}
EOF
  systemctl restart nginx
}
through_nginx() {
  curl -fsS -H "Host: vpn.example.com" http://127.0.0.1/api/v1/auth/login -H 'Content-Type: application/json' -d '{"username":"anna","password":"Test-4711-anna"}' |
    jq -er .token >/dev/null
}

opens() { ss -Hltnu | awk '{ print $1, $5 }' | grep -v ' 127\.\| \[::1\]' | sort -u; } # what the network can reach

# Where the rest of what more makes stands, and how to get it line by line.
tables="groups user_groups openvpn_profiles openvpn_profile_assignments wireguard_profiles wireguard_profile_assignments user_configs
  user_config_keys dashboards dashboard_items dashboard_users notification_recipients"
rows="--compact --no-create-info --skip-extended-insert --order-by-primary"
