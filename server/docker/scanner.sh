#!/usr/bin/env sh
set -eu

usage() {
  cat >&2 <<END
Usage: scanner.sh on ADDRESS CODE | on | off | status | remove

  on ADDRESS CODE  starts the scanner, which checks copied files for threats. The Access app shows
                   the whole line: page Remote management, Add a device, Scanner
  on               the scanner beside a server on this machine: it waits, and comes to the server by itself
                   once remote management is set up in the Access app. For every scanner: builds it again
                   and starts it, after an update and once a month, so that it has Debian's newest ClamAV
  off              stops it. Then nobody can copy files that have to be checked
  status           shows how it is doing
  remove           stops it and deletes its keys. Take it out in the Access app, too
END
  exit 1
}

stop() {
  echo "ERROR: $1" >&2
  exit 1
}

. "$(dirname "$0")/common.sh"

# The certificates that this machine trusts, also that of a company's own authority. The server has one of them.
for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/ca-bundle.pem; do
  [ ! -f "$f" ] || { export PROIDENTITY_CA_FILE="$f"; break; }
done

PROIDENTITY_SCANNER_NAME="$(hostname | cut -d . -f 1)"
export PROIDENTITY_SCANNER_NAME
[ ! -f "$ENV_FILE" ] || export PROIDENTITY_SCANNER_NETWORK=host # a server is on this machine, too

# In place of the one in common.sh, which is for the server.
compose() {
  docker compose -f "$SCRIPT_DIR/docker-compose.scanner.yml" "$@"
}
is_set_up() { compose run --rm --no-deps -T --entrypoint test setup -x /opt/proidentity-scanner/bin/agent </dev/null 2>/dev/null; }

case "$#:${1:-}" in
  3:on | 1:on)
    set -- "$PROJECT_DIR"/agents/agent-*-linux-* "$@"
    [ -f "$1" ] || stop "this folder has no program for the scanner. It comes with a release of the server."
    while [ "$1" != on ]; do shift; done
    beside=""
    if [ "$#" = 1 ] && [ -f "$ENV_FILE" ]; then
      beside="line"
      if [ "$(value PROIDENTITY_SCANNER)" != 1 ]; then # the server needs the folder that both share
        setting PROIDENTITY_SCANNER 1
        "$SCRIPT_DIR/up.sh" --no-build >/dev/null
      fi
    fi
    [ "$#" = 3 ] || [ -n "$beside" ] || docker volume inspect proidentity-scanner_program >/dev/null 2>&1 || usage
    docker volume create proidentity-scanner-line >/dev/null
    last="$(image_of proidentity-scanner-scanner-1)"
    echo "Building the scanner with the newest ClamAV. This takes a few minutes"
    compose build --quiet --no-cache scanner
    # The code goes through the standard input, so nobody sees it in the list of processes.
    if [ "$#" = 3 ]; then
      printf '%s\n' "$3" | compose run --rm --no-deps -T setup "$2" -
    elif is_set_up; then
      compose run --rm --no-deps -T setup </dev/null
    fi
    compose up -d --force-recreate scanner signatures $beside
    replaced proidentity-scanner-scanner-1 "$last"
    if [ "$#" = 1 ]; then
      exit 0
    fi
    echo "The first time it loads ClamAV's signatures, which takes a few minutes. Compare the short code and add"
    echo "it in the Access app:"
    compose exec -T scanner /opt/proidentity-scanner/bin/agent status wait
    ;;
  1:off)
    compose --profile beside stop
    ;;
  1:status)
    is_set_up || { echo "The scanner waits until remote management is set up in the Access app."; exit 0; }
    compose exec -T scanner /opt/proidentity-scanner/bin/agent status
    ;;
  1:remove)
    compose --profile beside down --volumes
    ;;
  *) usage ;;
esac
