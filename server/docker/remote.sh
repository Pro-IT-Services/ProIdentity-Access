#!/usr/bin/env sh
set -eu
. "$(dirname "$0")/common.sh"

usage() {
  cat >&2 <<EOF
Usage: remote.sh on | off | outside [off] | status

  on       starts relay, tunnel and guard, the containers for remote management. Then
           a full admin switches it on in the panel
  off      switches remote management off and takes them away, until you say "on" again
  outside  opens UDP port 51850 of this machine for you and your computers over the
           internet. "outside off" closes it again
  status   shows how it is doing

"on" finds this machine's address in the local network. If it is another one, write it
into $ENV_FILE:
  PROIDENTITY_REMOTE_BIND=192.168.1.10
A server that has only a public IP address has none: then "on" does the same as
"outside", and nothing else is open to the internet. For another port than 51850, write
PROIDENTITY_TUNNEL_PORT=... there.
EOF
  exit 1
}

stop() {
  echo "ERROR: $1" >&2
  exit 1
}

ask_server() {
  compose exec -T proidentity /app/proidentity remote "$@"
}

# at_most SETTING BYTES sets a container's memory limit, unless there is one: at
# most a quarter of this machine, so that the server and the database keep enough.
at_most() {
  if ! grep -q "^$1=." "$ENV_FILE"; then
    quarter="$(awk '$1 == "MemTotal:" { printf "%.0f", $2 * 256 }' /proc/meminfo)"
    [ "$quarter" -lt "$2" ] || quarter="$2"
    setting "$1" "$quarter"
  fi
}

tunnel_port() {
  grep -q '^PROIDENTITY_TUNNEL_PORT=.' "$ENV_FILE" || setting PROIDENTITY_TUNNEL_PORT 51850
}

# The address with which this machine reaches others, if it is one of a local network. A
# server with only a public one keeps the port for the local network to itself.
find_address() {
  grep -q '^PROIDENTITY_REMOTE_BIND=.' "$ENV_FILE" && return 0
  address="$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')"
  case "$address" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*)
      setting PROIDENTITY_REMOTE_BIND "$address"
      echo "Computers in your network will reach this server at $address, port 7443. If that is"
      echo "wrong, correct PROIDENTITY_REMOTE_BIND in $ENV_FILE and run this again."
      if [ -t 0 ]; then
        printf 'Do you or your computers also connect over the internet? [Y/n] '
        read -r answer || answer=n
        case "$answer" in [Nn]*) ;; *) tunnel_port ;; esac
      fi
      ;;
    *)
      setting PROIDENTITY_REMOTE_BIND 127.0.0.1
      tunnel_port
      echo "This server has only a public IP address."
      ;;
  esac
}

# What the provider or the router has to let through, if the port is open here.
say_port() {
  port="$(value PROIDENTITY_TUNNEL_PORT)"
  [ -n "$port" ] || return 0
  echo "If this machine or its provider has a firewall, open UDP port $port there."
  case "$(value PROIDENTITY_REMOTE_BIND)" in
    127.*) ;;
    *) echo "Behind a router, forward this port to $(value PROIDENTITY_REMOTE_BIND)." ;;
  esac
}

[ "$#" = 1 ] || [ "$*" = "outside off" ] || usage
[ -f "$ENV_FILE" ] || stop "there is no server yet. Run ./up.sh first."

# take_away: they also stay away after a restart and an update. common.sh looks at this setting.
take_away() {
  if parts_here; then
    compose rm -sf relay tunnel guard
  fi
  setting PROIDENTITY_REMOTE_PARTS 0
}

case "$1" in
  on)
    find_address
    at_most PROIDENTITY_RELAY_MEMORY 1073741824
    at_most PROIDENTITY_TUNNEL_MEMORY 805306368
    setting PROIDENTITY_REMOTE_PARTS 1
    find_image
    docker run --rm --pull never --network none --entrypoint /app/proidentity "$image" relay --supported >/dev/null 2>&1 ||
      stop "the image $image has no remote management. Run ./up.sh now: it builds a new one and starts everything. It ends the VPN connections for a moment."
    docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' "$(compose ps -q proidentity)" 2>/dev/null | grep -q /run/proidentity ||
      stop "the server was started without the folder for relay and tunnel. Run ./up.sh now: it starts everything. It ends the VPN connections for a moment."
    # Only these. The server goes on, and with it every VPN connection.
    compose up -d --no-deps --no-build relay tunnel guard || {
      take_away # or the next update would stop at the same fault
      stop "relay, tunnel and guard can't start, see above, so they are away again. The server goes on without them. If another program has port 7443, write PROIDENTITY_REMOTE_PORT=7444 into $ENV_FILE and run this again."
    }
    say_port
    echo "Now switch it on in the panel, page Remote management."
    ;;
  off)
    code=0
    ask_server off || code=$?
    take_away
    # 3: it was never switched on.
    case "$code" in
      0 | 3) ;;
      *) stop "remote management isn't switched off for good: after the next start of the server it may be on again. See the message above, put that right and run this once more." ;;
    esac
    ;;
  outside)
    parts_here || stop "relay and tunnel aren't there, so nothing is open. First: sudo proidentity remote on"
    if [ "${2:-}" = off ]; then
      ask_server outside off || true # it may not run, or was never switched on
      sed -i "/^PROIDENTITY_TUNNEL_PORT=/d" "$ENV_FILE"
    else
      tunnel_port
    fi
    # Only these two. The server goes on, and with it every VPN connection.
    compose up -d --no-deps --no-build tunnel guard
    if [ "${2:-}" = off ]; then
      echo "Nobody can connect over the internet any more."
    else
      say_port
      echo "Then open it in the panel, page Remote management, or make an installer for computers"
      echo "outside there."
    fi
    ;;
  status)
    ask_server status
    ;;
  *) usage ;;
esac
