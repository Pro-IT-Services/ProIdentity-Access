#!/usr/bin/env sh
# Puts a release in its place and starts all of it with Docker: server, database, relay, tunnel, and the scanner for copied files.
# install-release.sh runs it for a first installation and update-release.sh for an update, out of a package whose signature they
# have checked. The settings with all secrets are docker.env in the settings folder.
set -eu

from="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
to="${PROIDENTITY_INSTALL_DIR:-/opt/proidentity}"
config="${PROIDENTITY_CONFIG_DIR:-/etc/proidentity}"
env="$config/docker.env"
said="/var/log/proidentity-setup.log"

stop() {
  echo "ERROR: $1" >&2
  exit 1
}

say() { echo "$1" 2>/dev/null || true; } # nobody may be there any more to read it

# quietly WHAT COMMAND...: what Docker says goes into a file.
quietly() {
  say "$1"
  shift
  if ! "$@" >>"$said" 2>&1 </dev/null; then
    tail -n 15 "$said" >&2
    stop "that didn't work. All of it stands in $said. When the cause is gone, run the same command again."
  fi
}

# ours FILE: a Compose file as it was in one of our releases, whatever its line endings.
ours() { grep -q "^$(tr -d '\r' < "$1" | sha256sum | cut -d ' ' -f 1) " "$from/docker/compose-files.txt"; }

# A server from "git clone", as it was done before 0.8.0: its settings come along, and it keeps its volumes. Its folder may belong to an
# ordinary user, so nothing in there is started, also not by git.
take_over() {
  label() { docker inspect -f "{{index .Config.Labels \"com.docker.compose.$1\"}}" proidentity-server 2>/dev/null; }
  if ! old="$(label project.working_dir)"; then
    ! docker volume inspect docker_db_data >/dev/null 2>&1 ||
      stop "there is the database of an earlier Docker server, but that server isn't there. Start it once with its up.sh, then run this again."
    return 0
  fi
  [ -f "$old/.env" ] || stop "there is a Docker server already, but no settings $old/.env. Nothing was changed."
  if [ ! -f "$config/docker-compose.own.yml" ]; then
    label project.config_files | tr ',' '\n' > "$from/files"
    while read -r file; do
      ours "$file" || stop "$file isn't as we have made it. Put what is yours into $config/docker-compose.own.yml, which counts on top of ours, and run this again. If you need none of it, make that file empty. Nothing was changed."
    done < "$from/files"
    rm "$from/files"
  fi
  echo "Taking over the Docker server from $old"
  install -m 0600 "$old/.env" "$env"
  project="$(label project)"
  [ "$project" = docker ] || printf '\nCOMPOSE_PROJECT_NAME=%s\n' "$project" >> "$env"
}

# put brings the files in place. Later ones are the new version's, so it does the rest itself.
put() {
  : > "$said"
  chmod 0600 "$said"
  [ -d "$config" ] || install -d -m 0755 "$config"
  new=0
  if [ ! -f "$env" ]; then
    take_over
    [ -f "$env" ] || new=1
  fi
  # First beside the old files, so that a full disk stops it before anything has changed.
  rm -rf "${to:?}/.new"
  install -d -o root -g root -m 0755 "$to" "$to/.new"
  cp -R "$from/." "$to/.new/"
  chmod 0755 "$to/.new/bin/proidentity" "$to"/.new/*.sh "$to"/.new/docker/*.sh
  # The right one comes last. 0.0.0 is a new server that isn't complete yet, 0.0.1 one that was taken over. common.sh knows a release by
  # this file.
  [ -f "$to/VERSION" ] || echo "0.0.$((1 - new))" > "$to/VERSION"
  new=0
  [ "$(cat "$to/VERSION")" != 0.0.0 ] || new=1
  for f in "$to"/.new/*; do
    name="${f##*/}"
    rm -rf "${to:?}/$name"
    mv "$f" "$to/$name"
  done
  rm -rf "${to:?}/.new"
  [ -e /usr/local/bin/proidentity ] || ln -s "$to/install-release.sh" /usr/local/bin/proidentity
  exec sh "$to/docker/setup.sh" start "$new" "$@"
}

start() {
  . "$to/docker/common.sh"
  ensure_env >/dev/null
  quietly "Preparing this machine" "$to/docker/host-prep.sh"
  # The scanner needs 3 GB for itself. A machine that is sold with 4 GB has a little less. A server that was here before gets none unasked.
  scanner=0
  [ "$new" = 0 ] || [ "$(awk '$1 == "MemTotal:" { print int($2 / 1024) }' /proc/meminfo)" -lt 3600 ] || scanner=1
  told=1
  if [ -z "$(value PROIDENTITY_SCANNER)" ]; then
    setting PROIDENTITY_SCANNER "$scanner"
    told=0
  fi
  last="$(image_of proidentity-server)"
  quietly "Building and starting the server. This takes a few minutes" "$to/docker/up.sh" "$@"

  port="$(value PROIDENTITY_HTTP_PORT)"
  waited=0
  until curl -fs --noproxy '*' -o /dev/null "http://127.0.0.1:${port:-8080}/api/v1/info"; do
    waited=$((waited + 1))
    [ "$waited" -lt 120 ] || { docker logs --tail 10 proidentity-server >&2 || true; stop "the server doesn't answer. Look with: sudo docker logs proidentity-server"; }
    sleep 1
  done
  # Only a new server gets relay, tunnel and guard at once. One that was here before has to go on as it did, so there somebody asks for
  # them with "sudo proidentity remote on". And no server fails because another program has their port or their network.
  if [ "$new" = 1 ]; then
    say "Starting relay and tunnel for remote management"
    "$to/docker/remote.sh" on >>"$said" 2>&1 </dev/null ||
      say "That didn't work, see $said. The server runs without them. Later: sudo proidentity remote on"
  fi
  sed -n 's/^release_version="\(.*\)"$/\1/p' "$to/install-release.sh" > "$to/VERSION"
  replaced proidentity-server "$last"

  if [ "$(value PROIDENTITY_SCANNER)" = 1 ]; then
    quietly "Building the scanner for copied files, with ClamAV" "$to/docker/scanner.sh" on
  elif [ "$told" = 0 ]; then
    say "The scanner that checks copied files isn't on this machine, because it needs 4 GB of memory. The Access app has"
    say "the line for one on another machine. To add it here: sudo proidentity scanner on"
  fi
}

# The VPN may be the way on which somebody is here. It ends for a moment, and all of this goes on.
trap '' HUP PIPE
umask 022
if [ "${1:-}" = start ]; then
  new="$2"
  shift 2
  start "$@"
else
  put "$@"
fi
