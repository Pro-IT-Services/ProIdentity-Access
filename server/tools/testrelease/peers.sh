#!/usr/bin/env bash
# Does anybody lose the VPN while others come and go? Three computers stay connected and ping the server ten times a second,
# a fourth connects and disconnects ten times. Run it as root on a new server without any VPN, on a machine that is set back afterwards.
set -eu
. "$(cd "$(dirname "$0")" && pwd)/vpn.sh"
dir="$(mktemp -d)"
host="$(hostname -I | awk '{ print $1 }')"
token="$(admin_token)"
server="$(as "$token" POST /admin/servers "{\"name\":\"one\",\"endpoint\":\"$host\",\"port\":51820,\"interface_name\":\"wg0\",\"subnet\":\"10.8.0.0/24\"}" | jq -r .id)"

# connect NAME: a computer with a network of its own. Its tunnel goes out through the network of this machine.
connect() {
  session "$token" "$server" "$dir/$1.key" > "$dir/$1"
  jq -r .wg_config "$dir/$1" | grep -vE '^(PrivateKey|Address|DNS|MTU) *=' | sed "s|^\[Interface\]|&\nPrivateKey = $(cat "$dir/$1.key")|" > "$dir/$1.conf"
  ip netns add "$1" && ip link add "$1" type wireguard && ip link set "$1" netns "$1"
  ip netns exec "$1" wg setconf "$1" "$dir/$1.conf"
  ip -n "$1" addr add "$(jq -r .assigned_ip "$dir/$1")/24" dev "$1" && ip -n "$1" link set "$1" up
}
reaches() { ip netns exec "$1" ping -c 1 -W 2 10.8.0.1 >/dev/null; }

for pc in anna bob carl; do connect "$pc" && reaches "$pc"; done
for pc in anna bob carl; do ip netns exec "$pc" ping -i 0.1 10.8.0.1 > "$dir/$pc.ping" & done
bad=0
for _ in $(seq 10); do
  connect dora && reaches dora || { echo "dora connects, but doesn't reach the server"; bad=1; }
  sleep 1
  as "$token" DELETE "/sessions/$(jq -r .session_id "$dir/dora")" >/dev/null
  ! reaches dora || { echo "dora has no session any more, but still reaches the server"; bad=1; }
  ip netns del dora
done
pkill -INT -x ping
wait
for pc in anna bob carl; do
  echo "$pc: $(grep transmitted "$dir/$pc.ping")"
  grep -q ' 0% packet loss' "$dir/$pc.ping" || bad=1
done
[ "$(wg show wg0 peers | wc -l)" = 3 ] || { echo "not three peers: $(wg show wg0 allowed-ips)"; bad=1; }
exit "$bad"
