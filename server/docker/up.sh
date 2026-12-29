#!/usr/bin/env sh
set -eu
. "$(dirname "$0")/common.sh"

usage() {
  cat >&2 <<'EOF'
Usage: up.sh [--no-build | --go-back]

Builds the server from this source and starts it.

  --no-build  starts the image that is already there
  --go-back   builds this source even if it is older than the image. First restore
              the database backup from before the update
EOF
  exit 1
}

[ "$#" -le 1 ] || usage
case "${1:-}" in
  ""|--no-build|--go-back) ;;
  *) usage ;;
esac

ensure_env
# Docker would stop the whole server for that, also the VPN.
port="$(https_port)"
if [ -n "$port" ] && listens "$port" && ! docker port proidentity-server 8443 >/dev/null 2>&1; then
  echo "ERROR: another program has port $port already. If it is your web proxy: set PROIDENTITY_HTTPS_PORT=0" >&2
  echo "in $ENV_FILE and run up.sh again. Nothing was changed." >&2
  exit 1
fi
find_image
if [ "${1:-}" = "--no-build" ]; then
  if ! image_exists; then
    echo "ERROR: there is no image $image yet. Run ./up.sh without --no-build." >&2
    exit 1
  fi
else
  [ "${1:-}" = "--go-back" ] || refuse_older_source
  build_image
fi
compose up -d --no-build
compose ps

port="$(https_port)"
if [ -n "$port" ]; then
  code=""
  for _ in 1 2 3 4 5; do
    code="$(docker exec proidentity-server /app/proidentity https-code 2>/dev/null)" && break
    sleep 2
  done
  address="$(ip -o route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\) .*/\1/p')" # nothing is sent for that
  [ "$port" = 443 ] && port="" || port=":$port"
  hint=""
  case "$address" in
    10.* | 192.168.* | 172.1[6-9].* | 172.2[0-9].* | 172.3[01].*) hint="
  (over the internet: https:// and the public IP address)" ;;
  esac
  cat <<EOF

Open this in a browser or in the Access app:

  https://${address:-ADDRESS-OF-THIS-MACHINE}$port$hint

The server makes its certificate itself, so the browser warns you. The app asks
whether this is the code of your server:

  ${code:-sudo docker exec proidentity-server /app/proidentity https-code}

With a web proxy in front: set PROIDENTITY_HTTPS_PORT=0 in $ENV_FILE and run up.sh again.
EOF
# A web proxy on this host reaches the container from the gateway of its network.
elif ! grep -q '^PROIDENTITY_TRUSTED_PROXIES=.' "$ENV_FILE"; then
  gateway="$(docker network inspect proidentity -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' 2>/dev/null | cut -d ' ' -f 1 || true)"
  echo ""
  echo "Behind a web proxy, everyone looks like the proxy until the server knows its address."
  echo "For a proxy on this host, set this in $ENV_FILE and run up.sh again:"
  echo "  PROIDENTITY_TRUSTED_PROXIES=${gateway:-<gateway of the Docker network proidentity>}"
fi

