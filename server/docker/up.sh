#!/usr/bin/env sh
set -eu
. "$(dirname "$0")/common.sh"

ensure_env
compose up -d --build
compose ps

# A web proxy on this host reaches the container from the gateway of its network.
if ! grep -q '^PROIDENTITY_TRUSTED_PROXIES=.' "$ENV_FILE"; then
  gateway="$(docker network inspect proidentity -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' 2>/dev/null | cut -d ' ' -f 1 || true)"
  echo ""
  echo "Behind a web proxy, everyone looks like the proxy until the server knows its address."
  echo "For a proxy on this host, set this in $ENV_FILE and run up.sh again:"
  echo "  PROIDENTITY_TRUSTED_PROXIES=${gateway:-<gateway of the Docker network proidentity>}"
fi

