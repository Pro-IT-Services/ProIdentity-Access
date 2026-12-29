#!/usr/bin/env sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_DIR="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
ENV_FILE="$SCRIPT_DIR/.env"
COMPOSE_FILE="$SCRIPT_DIR/docker-compose.yml"
HTTPS_FILE="$SCRIPT_DIR/docker-compose.https.yml"
REMOTE_FILE="$SCRIPT_DIR/docker-compose.remote.yml"
OUTSIDE_FILE="$SCRIPT_DIR/docker-compose.outside.yml"
BESIDE_FILE="$SCRIPT_DIR/docker-compose.beside.yml"

# In a release (setup.sh) the program is there already, checked by its signature, and the settings lie where no update touches them.
if [ -f "$PROJECT_DIR/VERSION" ] && [ ! -d "$PROJECT_DIR/cmd" ]; then
  ENV_FILE="${PROIDENTITY_CONFIG_DIR:-/etc/proidentity}/docker.env"
  export PROIDENTITY_PROGRAM=release PROIDENTITY_GO_TAGS=remote
fi
# What somebody has added to the Compose files. No update touches it.
OWN_FILE="$(dirname "$ENV_FILE")/docker-compose.own.yml"

# With an address for them in .env, relay, tunnel and guard belong to this server too. So every
# script acts on all containers, and none keeps an old image. "remote.sh off" takes them away, until somebody says "on". The port for
# computers outside comes from another file, and so does the folder that the server shares with a scanner on this machine.
parts_here() { [ -n "$(value PROIDENTITY_REMOTE_BIND)" ] && [ "$(value PROIDENTITY_REMOTE_PARTS)" != 0 ]; }
compose() {
  # The last file counts most, so this one has to be the first here.
  if [ -s "$OWN_FILE" ]; then
    set -- -f "$OWN_FILE" "$@"
  fi
  if [ "$(value PROIDENTITY_SCANNER)" = 1 ]; then
    docker volume create proidentity-scanner-line >/dev/null
    set -- -f "$BESIDE_FILE" "$@"
  fi
  if [ -f "$REMOTE_FILE" ] && grep -q '^PROIDENTITY_REMOTE_BIND=.' "$ENV_FILE" 2>/dev/null; then
    if [ -f "$OUTSIDE_FILE" ] && grep -q '^PROIDENTITY_TUNNEL_PORT=.' "$ENV_FILE"; then
      set -- -f "$OUTSIDE_FILE" "$@"
    fi
    set -- -f "$REMOTE_FILE" "$@"
    if parts_here; then
      set -- --profile remote "$@"
    fi
  fi
  if [ -n "$(https_port)" ]; then
    set -- -f "$HTTPS_FILE" "$@"
  fi
  docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" "$@"
}

# value NAME reads one of .env, and setting NAME VALUE writes it.
value() { sed -n "s/^$1=//p" "$ENV_FILE" 2>/dev/null | tail -n 1 | tr -d '\r'; }
setting() {
  sed -i "/^$1=/d" "$ENV_FILE"
  [ -z "$(tail -c 1 "$ENV_FILE")" ] || echo >> "$ENV_FILE"
  echo "$1=$2" >> "$ENV_FILE"
}

# https_port is the one at which the server itself has HTTPS. Nothing: a web proxy has it.
https_port() {
  sed -n 's/^PROIDENTITY_HTTPS_PORT=\([1-9][0-9]*\).*/\1/p' "$ENV_FILE" 2>/dev/null
}

# listens PORT: some program of this machine has it. The kernel says so, in hexadecimal.
listens() {
  cat /proc/net/tcp /proc/net/tcp6 2>/dev/null |
    awk -v port="$(printf ':%04X' "$1")" '$4 == "0A" && substr($2, length($2) - 4) == port { found = 1 } END { exit !found }'
}

random_secret() {
  length="${1:-48}"
  tr -dc 'A-Za-z0-9' < /dev/urandom 2>/dev/null | head -c "$length"
}

ensure_env() {
  if [ ! -f "$ENV_FILE" ]; then
    install -m 0600 "$SCRIPT_DIR/.env.example" "$ENV_FILE"
    db_pass="$(random_secret 32)"
    root_pass="$(random_secret 32)"
    jwt_secret="$(random_secret 64)"
    admin_pass="$(random_secret 24)"
    sed -i "s/replace-with-random-db-password/$db_pass/" "$ENV_FILE"
    sed -i "s/replace-with-random-root-password/$root_pass/" "$ENV_FILE"
    sed -i "s/replace-with-random-secret-at-least-32-characters/$jwt_secret/" "$ENV_FILE"
    sed -i "s/replace-with-random-admin-password/$admin_pass/" "$ENV_FILE"
    if listens "$(https_port)"; then # by a web proxy, most likely
      sed -i 's/^PROIDENTITY_HTTPS_PORT=.*/PROIDENTITY_HTTPS_PORT=0/' "$ENV_FILE"
    fi
    chmod 0600 "$ENV_FILE"
    echo "Wrote $ENV_FILE"
    echo "Initial admin password: $admin_pass"
  fi
}

# find_image sets $image to the one that Compose builds and starts. Compose says it
# itself: how it reads .env, with comments and quotes, only it knows.
find_image() {
  image="$(compose config | awk '
    /^  [^ ]/ { service = $1 }
    service == "proidentity:" && /^    image:/ { print $2 }' | tr -d "\"'")"
  if [ -z "$image" ]; then
    echo "ERROR: Docker Compose doesn't name the image of the server. Nothing was changed." >&2
    exit 1
  fi
}

# Every build leaves the image before it. image_of CONTAINER names it, and after a good start replaced CONTAINER IMAGE deletes it.
image_of() { docker inspect -f '{{.Image}}' "$1" 2>/dev/null || true; }
replaced() {
  if [ -n "$2" ] && [ "$(image_of "$1")" != "$2" ]; then
    docker image rm "$2" >/dev/null 2>&1 || true # another container may still use it
  fi
}

image_exists() {
  docker image inspect "$image" >/dev/null 2>&1
}

# A newer server has already changed the database, and an older one would start on
# it without noticing. So an older source is only built on purpose.
refuse_older_source() {
  image_exists || return 0
  source_version="$(sed -n 's/^release_version="\(.*\)"$/\1/p' "$PROJECT_DIR/install-release.sh")"
  # Images before 0.7.40 don't answer.
  image_version="$(docker run --rm --pull never --network none --entrypoint /app/proidentity "$image" release-check --version 2>/dev/null |
    sed -n 's/^Version: //p' || true)"
  if [ -z "$image_version" ] || [ "$image_version" = "$source_version" ] ||
    [ "$(printf '%s\n%s\n' "$image_version" "$source_version" | sort -V | tail -n 1)" = "$source_version" ]; then
    return 0
  fi
  cat >&2 <<EOF
ERROR: This source is version $source_version, but this server already has $image_version.
Please wait for the next version. To go back, first restore the database backup
from before the update, then run ./up.sh --go-back.
EOF
  exit 1
}

build_image() {
  if compose build proidentity; then
    return 0
  fi
  echo "" >&2
  echo "ERROR: the image wasn't built. The running containers stay as they are." >&2
  if image_exists; then
    echo "To start the image that is already there: ./up.sh --no-build" >&2
  fi
  exit 1
}
