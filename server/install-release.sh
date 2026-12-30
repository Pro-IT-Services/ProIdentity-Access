#!/usr/bin/env sh
set -eu

# The release this script belongs to, written here before every release. It
# installs exactly this one, unless the command names another. The server's
# program takes its version and day from here too.
release_version="0.8.1"
# shellcheck disable=SC2034
release_date="2026-12-30"
# The half of the release key that OpenSSL can check, and the ID of the whole
# key. Empty until the keys are made: then nothing gets installed.
release_key="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAci6mwj6UzPDc0Shos/j3r9+mHUkJJWqGu6FXmk5jYNE=
-----END PUBLIC KEY-----"
release_key_id="ce7012548f79617c6621886477a16a7db440abcf1af55b732851636987fc0f17"

usage() {
  cat >&2 <<'EOF'
Usage: install.sh native | docker | scanner | update | backup [FOLDER] | restore FILE |
                  restart | status

  native    the server, directly on this machine
  docker    the server and everything around it with Docker: database, relay, tunnel, and
            the scanner that checks copied files for threats
  scanner   how to get only this scanner, for a server on another machine
  update    brings a server that is here to the newest version. --recover: also if it is
            signed with a new key, whose code stands in our mail and on our website
  backup    puts one file with the database and the settings into /var/backups/proidentity
  restore   puts such a file back, with the storage key beside it or already on this server
  restart   takes changes in the settings: /etc/proidentity/proidentity.env, with Docker docker.env
  status    how the server is doing, its address and its code

Without a word it asks which one. Once a server is here: sudo proidentity WORD
Only packages with a valid signature of ProIdentity are installed.

As older guides call it:
       install-release.sh OWNER/REPO [VERSION]
       install-release.sh --fetch FOLDER OWNER/REPO VERSION [CODE]

Installs the release that this script belongs to, or VERSION when it is given.
--fetch only downloads and checks the package, and unpacks it to FOLDER/package.
With CODE it also takes a new key, if the key has this code.

Environment:
  PROIDENTITY_INSTALL_DIR   default: /opt/proidentity
  PROIDENTITY_CONFIG_DIR    default: /etc/proidentity
  PROIDENTITY_SERVICE_NAME  default: proidentity
  PROIDENTITY_SERVER_OS     default: linux
  PROIDENTITY_SERVER_ARCH   default: amd64
  PROIDENTITY_DATABASE_NAME default: proidentity
  PROIDENTITY_DATABASE_USER generated when not set
  PROIDENTITY_DATABASE_PASS generated when not set
  PROIDENTITY_DATABASE_HOST default: 127.0.0.1:3306
  PROIDENTITY_DATABASE_DSN  generated when not set
  PROIDENTITY_TRUSTED_PROXIES comma-separated trusted reverse proxy IPs/CIDRs
  PROIDENTITY_TRUST_LOOPBACK_PROXY set to 1 when a local reverse proxy forwards HTTP
  PROIDENTITY_HTTPS_PORT    port for HTTPS with the server's own certificate, 0 for none.
                            Default for a new server: 443, if nothing listens there and
                            neither of the two lines above names a proxy
  PROIDENTITY_BACKUP_GPG_KEY  file with a GPG public key: a backup is encrypted for it
  PROIDENTITY_RELEASE_BASE  for tests: another place with a folder v<version> for
                            each release, https://, http:// or file://
EOF
}

# brings PACKAGE...: from the packages of this system.
brings() {
  [ "$#" -gt 0 ] || return 0
  if ! command -v apt-get >/dev/null 2>&1; then
    echo "ERROR: this machine lacks $*. Install that and run this again." >&2
    return 1
  fi
  echo "Installing $*"
  said="$(mktemp)"
  if ! { apt-get -o DPkg::Lock::Timeout=300 update &&
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y --no-remove "$@"; } >"$said" 2>&1 </dev/null; then
    tail -n 5 "$said" >&2
    rm -f "$said"
    echo "ERROR: $* can't be installed." >&2
    return 1
  fi
  rm -f "$said"
}

# enough MEMORY DISK, both in MB: a machine that is too small says so now, and not half an hour later.
enough() {
  memory="$(awk '$1 == "MemTotal:" || $1 == "SwapTotal:" { kb += $2 } END { print int(kb / 1024) }' /proc/meminfo)"
  disk="$(df -Pm /var | awk 'NR == 2 { print $4 }')"
  [ "$memory" -ge "$1" ] || refuse "this machine has $memory MB of memory, and this needs $1 MB."
  [ "$disk" -ge "$2" ] || refuse "this machine has $disk MB of free disk space, and this needs $2 MB."
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: $1 is required." >&2
    exit 1
  fi
}

random_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 48 | tr -d '\n'
  else
    dd if=/dev/urandom bs=48 count=1 2>/dev/null | base64 | tr -d '\n'
  fi
}

random_alnum() {
  length="${1:-32}"
  # Once dd has enough, tr can't write any more. While PIPE is ignored (see main), it says so.
  LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null | dd bs=1 count="$length" 2>/dev/null
}

sql_escape() {
  printf "%s" "$1" | sed "s/'/''/g"
}

# listens PORT: some program of this machine has it. The kernel says so, in hexadecimal.
listens() {
  cat /proc/net/tcp /proc/net/tcp6 2>/dev/null |
    awk -v port="$(printf ':%04X' "$1")" '$4 == "0A" && substr($2, length($2) - 4) == port { found = 1 } END { exit !found }'
}

# own_https says at which port a new server has HTTPS with its own certificate, 0 for
# nowhere: with a web proxy in front that one has it.
own_https() {
  if [ -n "${PROIDENTITY_HTTPS_PORT+set}" ]; then
    echo "${PROIDENTITY_HTTPS_PORT:-0}"
  elif [ -n "${PROIDENTITY_TRUSTED_PROXIES:-}" ] || [ "${PROIDENTITY_TRUST_LOOPBACK_PROXY:-}" = 1 ] || listens 443; then
    echo 0
  else
    echo 443
  fi
}

# own_address is the one with which this machine reaches others. Nothing is sent for that.
own_address() {
  found="$(ip -o route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([^ ]*\).*/\1/p')"
  [ -n "$found" ] || found="$(hostname -I 2>/dev/null | cut -d ' ' -f 1)"
  case "$found" in
    "") echo "ADDRESS-OF-THIS-MACHINE" ;;
    *:*) echo "[$found]" ;;
    *) echo "$found" ;;
  esac
}

# database_lines makes database and user, with the password that stands in proidentity.env.
database_lines() {
  cat <<SQL
CREATE DATABASE IF NOT EXISTS \`$(sql_escape "$db_name")\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '$(sql_escape "$db_user")'@'localhost' IDENTIFIED BY '$(sql_escape "$db_pass")';
ALTER USER '$(sql_escape "$db_user")'@'localhost' IDENTIFIED BY '$(sql_escape "$db_pass")';
GRANT ALL PRIVILEGES ON \`$(sql_escape "$db_name")\`.* TO '$(sql_escape "$db_user")'@'localhost';
FLUSH PRIVILEGES;
SQL
}

# by_hand says what is left to do if this script doesn't set up the database.
by_hand() {
  echo "Initial admin password: $admin_pass"
  echo "Generated database name: $db_name"
  echo "Generated database user: $db_user"
  echo "Generated database password: $db_pass"
  echo ""
  echo "If the database/user do not already exist, create them with:"
  database_lines
}

# offers asks whether it shall do all the rest. The word "native" has said so already. Otherwise only somebody
# who sits here can, and whoever names something of a database has one. packages is what has to be installed for it.
offers() {
  if [ -n "${PROIDENTITY_DATABASE_NAME:-}${PROIDENTITY_DATABASE_USER:-}${PROIDENTITY_DATABASE_PASS:-}${PROIDENTITY_DATABASE_HOST:-}${PROIDENTITY_DATABASE_DSN:-}" ] || { [ -z "$word" ] && { [ ! -t 0 ] || [ ! -t 1 ]; }; }; then
    return 1
  fi
  packages=""
  command -v mariadb >/dev/null 2>&1 || packages="mariadb-server"
  command -v iptables >/dev/null 2>&1 || packages="${packages:+$packages }iptables"
  if [ -n "$packages" ] && ! command -v apt-get >/dev/null 2>&1; then
    return 1
  fi
  [ -z "$word" ] || return 0
  echo ""
  echo "Set up the rest now? This ${packages:+installs $packages, }makes the database and starts the server."
  echo "Say n if you have a database of your own. If you move a server here, press Enter, and"
  echo "then: sudo proidentity restore FILE"
  printf "[Y/n] "
  read -r answer || return 1
  case "$answer" in
    ""|[Yy]|[Yy][Ee][Ss]) ;;
    *) return 1 ;;
  esac
}

# sets_up_database makes the database, but never touches one that has something in it.
sets_up_database() {
  # shellcheck disable=SC2086
  brings $packages || return 1
  systemctl enable --now mariadb >/dev/null 2>&1 || true
  if ! tables="$(mariadb -N -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = '$db_name'" 2>"$tmp/said" </dev/null)"; then
    cat "$tmp/said" >&2
    echo "ERROR: root can't open MariaDB here without a password." >&2
    return 1
  elif [ "$tables" != 0 ]; then
    echo "ERROR: there is a database $db_name with something in it, so nothing was done with it." >&2
    return 1
  fi
  echo "Making the database"
  database_lines | mariadb
}

# starts brings the server up and waits until it answers.
starts() {
  echo "Starting the server"
  systemctl start "$service_name.service" || true
  waited=0
  until curl -fs -o /dev/null http://127.0.0.1:8080/api/v1/info; do
    waited=$((waited + 1))
    if [ "$waited" -ge 120 ]; then # the first start makes all tables, and some disks are slow
      journalctl -u "$service_name.service" -n 10 --no-pager >&2 || true
      echo "ERROR: the server doesn't answer. Look with: systemctl status $service_name" >&2
      return 1
    fi
    sleep 1
  done
}

# --- the words of a person ------------------------------------------------------------------

# here says what this machine has: native, docker, or clone, a Docker server from "git clone" as before 0.8.0.
here() {
  if [ -f "$config_dir/docker.env" ]; then
    echo docker
  elif [ -x "$program" ]; then
    echo native
  elif docker inspect proidentity-server >/dev/null 2>&1; then
    echo clone
  fi
}

# choose asks the only question. The answer comes from the terminal, because the script itself may come through a pipe.
choose() {
  if ! (: </dev/tty) 2>/dev/null; then
    usage
    exit 1
  fi
  if [ -n "$(here)" ]; then
    printf "ProIdentity Access is on this machine already. Update it now? [Y/n] "
    read -r answer </dev/tty || exit 1
    case "$answer" in
      ""|[Yy]|[Yy][Ee][Ss]) word="update" ;;
      *) echo "Nothing was changed."; exit 0 ;;
    esac
    return
  fi
  cat <<EOF
ProIdentity Access $release_version. What do you want on this machine?

  1  The server, directly on this machine
  2  The server and everything around it with Docker, also the scanner that checks copied
     files for threats. Docker is installed if it is missing
  3  Only this scanner, for a server on another machine

EOF
  printf "Type a number, or press Enter for 1: "
  read -r answer </dev/tty || exit 1
  case "$answer" in
    ""|1) word="native" ;;
    2) word="docker" ;;
    3) word="scanner" ;;
    *) refuse "\"$answer\" isn't one of them." ;;
  esac
}

# prepares MEMORY DISK: whether the server can run here at all, and what this script itself needs.
prepares() {
  if [ -z "${PROIDENTITY_SERVER_ARCH:-}" ] && [ "$(uname -m)" != x86_64 ]; then
    refuse "there is no server for this processor ($(uname -m)) yet. It needs Intel or AMD, 64 bit. Only the scanner and the agent run on ARM."
  fi
  enough "$1" "$2"
  tools=""
  for tool in curl openssl; do
    command -v "$tool" >/dev/null 2>&1 || tools="$tools $tool"
  done
  [ -e /etc/ssl/certs/ca-certificates.crt ] || [ -d /etc/pki ] || tools="$tools ca-certificates"
  # shellcheck disable=SC2086
  brings $tools
}

has_compose() { docker compose version >/dev/null 2>&1; }

# brings_docker installs it from the packages of this system if it is missing.
brings_docker() {
  case "$(readlink -f "$(command -v docker || echo /none)")" in
    */snap) refuse "Docker is here as a snap, which can't read /opt. Take it away with: snap remove docker. Then run this again." ;;
  esac
  if ! has_compose && command -v apt-get >/dev/null 2>&1; then
    apt-get -o DPkg::Lock::Timeout=300 update >/dev/null 2>&1 </dev/null || true
    packages=""
    if apt-cache show docker-compose-v2 >/dev/null 2>&1; then
      packages="docker-compose-v2" # Ubuntu
    elif apt-cache show docker-compose 2>/dev/null | grep -q '^Version: [2-9]'; then
      packages="docker-compose" # Debian 13
    fi
    if [ -n "$packages" ]; then
      command -v docker >/dev/null 2>&1 || packages="docker.io $packages"
      ! apt-cache show docker-buildx >/dev/null 2>&1 || packages="$packages docker-buildx"
      # shellcheck disable=SC2086
      brings $packages || true
    fi
  fi
  has_compose || refuse "this system has no package of Docker with Compose 2. Install it as in https://docs.docker.com/engine/install/ and run this again, or take the server without Docker, with the word native."
  docker info >/dev/null 2>&1 || systemctl enable --now docker >/dev/null 2>&1 || true
  docker info >/dev/null 2>&1 || refuse "Docker doesn't run. Look with: systemctl status docker"
}

# begins sees to it that no two of these run at once, and makes the folder for the download.
begins() {
  # The updater puts its files in the same places. Whoever can open this file can hold its lock for ever, so only root can.
  lock="/run/$service_name-update.lock"
  (umask 077 && : >> "$lock") && chmod 600 "$lock"
  exec 9> "$lock"
  if ! flock -n 9; then
    echo "ERROR: another update is still running. Try again in a few minutes. Nothing was changed." >&2
    exit 1
  fi
}

# with_docker installs everything with Docker, or puts this release over an older one. All else is docker/setup.sh of the package.
with_docker() {
  before="$(here)"
  [ "$before" != native ] || refuse "there is a server directly on this machine already. For the newest version: sudo proidentity update"
  if [ -z "$before" ]; then
    prepares 1800 10000
    [ "$disk" -ge 25000 ] || echo "Remote management needs 20 GB of free disk space later, for its recordings. Here are $((disk / 1000)) GB. All else works."
  fi
  installed="$(cat "$install_dir/VERSION" 2>/dev/null || echo 0.0.0)"
  if version_gt "$version" "$installed" && [ "${1:-}" != --go-back ]; then
    refuse "version $installed is installed, and this script would install the older version $version. To go back: docs/update.md"
  fi
  brings_docker
  begins
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  fetch "$tmp"
  echo "Installing version $version of $release_day with Docker"
  sh "$tmp/package/docker/setup.sh" "$@" || exit $?
  echo ""
  echo "The server runs."
  where
  # Also when the first try was broken off, and this is the second one.
  if [ "$before" != clone ] && [ "$installed" = 0.0.0 ]; then
    first_words "$(setting_of WG_ADMIN_PASS)"
  fi
}

# updates hands over to the updater of this server. One from before 0.7.40 checks no signature, so it takes the one of this release,
# out of the package, after this script has checked that.
updates() {
  case "$(here)" in
    "") refuse "there is no server on this machine yet." ;;
    clone) with_docker; return ;;
  esac
  if [ -x "$install_dir/update-release.sh" ] && program_checks; then
    exec "$install_dir/update-release.sh" "$@"
  fi
  prepares 0 0
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  fetch "$tmp"
  sh "$tmp/package/update-release.sh" "$@"
}

# setting_of NAME: one of the server's settings.
setting_of() {
  local from="$config_dir/proidentity.env"
  [ ! -f "$config_dir/docker.env" ] || from="$config_dir/docker.env"
  sed -n "s/^[[:space:]]*$1=//p" "$from" 2>/dev/null | tail -n 1 | tr -d "\"'\r"
}

# server WORD...: the program of this server.
server() {
  if [ "$(here)" = native ]; then
    "$program" "$@"
  else
    docker exec proidentity-server /app/proidentity "$@"
  fi
}

# version_here is the one that is installed. Before 0.7.40 the program doesn't say it.
version_here() { (cd / && server release-check --version 2>/dev/null) | sed -n 's/^Version: //p'; }

# where names the address of this server, and its code for the app.
where() {
  if [ "$(here)" = native ]; then
    port="$(setting_of PROIDENTITY_HTTPS_PORT)"
  else
    port="$(docker port proidentity-server 8443/tcp 2>/dev/null | sed -n 's/.*://p' | head -n 1)"
  fi
  # A version from before that doesn't know the word https-code, and gives none.
  if [ "${port:-0}" = 0 ] || ! https_code="$(server https-code 2>/dev/null)" || [ -z "$https_code" ]; then
    echo "It listens at http://127.0.0.1:8080. Let your web proxy forward to it."
    return
  fi
  if [ "$port" = 443 ]; then port=""; else port=":$port"; fi
  address="$(own_address)"
  hint=""
  case "$address" in
    10.* | 192.168.* | 172.1[6-9].* | 172.2[0-9].* | 172.3[01].*) hint="
  (over the internet: https:// and the public IP address)" ;;
  esac
  cat <<EOF
Open this in a browser or in the Access app:

  https://$address$port$hint

The server makes its certificate itself, so the browser warns you. The app asks
whether this is the code of your server:

  $https_code
EOF
}

# first_words PASSWORD: what somebody has to know once.
first_words() {
  copy_key="$config_dir/storage.key"
  [ "$(here)" = native ] || copy_key="sudo docker cp proidentity-server:/var/lib/proidentity/storage.key ."
  cat <<EOF

Sign in as admin with this password, and change it there: $1

To update later:  sudo proidentity update
For a backup:     sudo proidentity backup
Keep a copy of the storage key in another place, because no backup works without it:
                  $copy_key
EOF
}

status() {
  case "$(here)" in
    "") refuse "there is no server on this machine yet." ;;
    native) how="directly on this machine"; runs="$(systemctl is-active "$service_name.service" || true)" ;;
    *) how="with Docker"; runs="$(docker inspect -f '{{.State.Status}}' proidentity-server 2>/dev/null || echo gone)" ;;
  esac
  installed="$(version_here)"
  echo "ProIdentity Access ${installed:-from before 0.7.40}, $how: $runs"
  case "$runs" in
    active|running) ;;
    *) exit 1 ;;
  esac
  if [ -n "$installed" ]; then
    remote="$(cd / && server remote status 2>/dev/null | head -n 1)"
    echo "${remote:-Remote management: off}"
  fi
  echo ""
  where
}

# --- backup and restore ----------------------------------------------------------------------

# knows_places finds the database, the folder of the server and the storage key, of whichever kind the server is.
knows_places() {
  kind="$(here)"
  settings="$config_dir/proidentity.env"
  [ "$kind" = native ] || settings="$config_dir/docker.env"
  [ -n "$kind" ] || refuse "there is no server on this machine yet. Install it first, the same way as the old one."
  if [ "$kind" = native ]; then
    beside=/var/lib/proidentity
    key="$(setting_of PROIDENTITY_STORAGE_KEY_FILE)"
    [ -n "$key" ] || key="$(sed -n 's/^[[:space:]]*storage_key_file:[[:space:]]*//p' "$config_dir/config.yaml" | sed 's/[[:space:]]#.*//' | tr -d "\"' \t\r" | head -n 1)"
    case "$key" in
      "") key="$config_dir/storage.key" ;;
      /*) ;;
      *) key="$config_dir/$key" ;;
    esac
    copy_key="  $key"
    dsn="$(setting_of PROIDENTITY_DATABASE_DSN)"
    [ -n "$dsn" ] || dsn="$(sed -n 's/^[[:space:]]*dsn:[[:space:]]*//p' "$config_dir/config.yaml" | tr -d "\"'\r" | head -n 1)"
    case "$dsn" in
      *:*@tcp\(*:*\)/*) ;;
      *) refuse "this server names its database in a way that this script doesn't know. See docs/backup.md, \"By hand\"." ;;
    esac
    db_user="${dsn%%:*}" db_pass="${dsn#*:}" db_host="${dsn##*@tcp(}" db_name="${dsn##*)/}"
    db_pass="${db_pass%@tcp(*}" db_host="${db_host%%)*}" db_name="${db_name%%\?*}"
    db_port="${db_host##*:}" db_host="$(printf '%s' "${db_host%:*}" | tr -d '[]')"
    db_check
  else
    beside="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/proidentity"}}{{.Source}}{{end}}{{end}}' proidentity-server)"
    [ -d "$beside" ] || refuse "the folder of the server isn't a volume of Docker, so this script can't find it."
    inside="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' proidentity-server | sed -n 's/^PROIDENTITY_STORAGE_KEY_FILE=//p')"
    inside="$(docker exec proidentity-server readlink -f "$inside" 2>/dev/null || echo "$inside")"
    case "$inside" in
      "") key="$beside/storage.key" inside=/var/lib/proidentity/storage.key ;; # before 0.7.39 there was none
      /var/lib/proidentity/*) key="$beside/${inside#/var/lib/proidentity/}" ;;
      *) refuse "the storage key isn't in the volume of the server, so this script can't find it." ;;
    esac
    copy_key="  sudo docker cp proidentity-server:$inside ."
    db_name="$(docker exec proidentity-db printenv MARIADB_DATABASE)" || refuse "the container proidentity-db doesn't run."
    # One that was built from the source has its settings in its own folder.
    compose_dir="$install_dir/docker"
    if [ "$kind" = clone ]; then
      compose_dir="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' proidentity-server)"
      settings="$compose_dir/.env"
    fi
  fi
}

# db_check says how the database proves who it is: on this machine it need not, and on another one as the server itself wants it (the word tls
# in the address of its database).
db_check() {
  local file
  db_tls="--skip-ssl-verify-server-cert"
  case "$db_host" in
    127.0.0.1|::1|localhost) return ;;
  esac
  # Any other word is a name for "check it" to the server, too. Of several the last one counts.
  case "$(printf '%s' "$dsn" | sed -n 's/.*[?&]tls=\([^&]*\).*/\1/p' | tr '[:upper:]' '[:lower:]')" in
    ""|0|false|skip-verify|preferred)
      echo "The server doesn't check who its database at $db_host is, so this doesn't either. tls=true in PROIDENTITY_DATABASE_DSN changes that." >&2
      ;;
    *)
      for file in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
        [ ! -f "$file" ] || db_tls="--ssl --ssl-verify-server-cert --ssl-ca=$file"
      done
      [ "${db_tls#--ssl }" != "$db_tls" ] || refuse "this machine has no list of certificates that it trusts. Install the package ca-certificates."
      ;;
  esac
}

# db COMMAND...: a program of MariaDB for the server's own database. The password stands in no list of processes.
db() {
  local tool
  if [ "$kind" = native ]; then
    command -v "$1" >/dev/null 2>&1 || refuse "$1 is missing. Install the package mariadb-client."
    tool="$1"
    shift
    # shellcheck disable=SC2086
    MYSQL_PWD="$db_pass" "$tool" $db_tls -h "$db_host" -P "$db_port" -u "$db_user" "$@"
  else
    docker exec -i proidentity-db sh -c 'tool="$1"; shift; MYSQL_PWD="$MARIADB_ROOT_PASSWORD" exec "$tool" -uroot "$@"' sh "$@"
  fi
}

no_pattern() { printf '%s' "$1" | sed 's/[][*?\\]/\\&/g'; } # a file name for find, whatever signs it has

# Every setting with such a name is a secret of this machine: passwords, the address of the database, and what signs who is signed in.
secret='[A-Za-z_]*([Pp][Aa][Ss][Ss]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Dd][Ss][Nn])[A-Za-z_]*'

# backup FOLDER: one file with the database, the settings and what the server keeps beside it. Left out are the storage key, also while it is
# being changed, and the values of all settings that are secrets: another machine has its own. Neither is ever copied, not even for a moment, and
# in FOLDER, which may be a disk of somebody else, nothing lies but the finished file.
backup() {
  local folder gpg_key file key_name real same config_real names
  knows_places
  gpg_key="${PROIDENTITY_BACKUP_GPG_KEY:-}"
  if [ -n "$gpg_key" ]; then
    command -v gpg >/dev/null 2>&1 || refuse "gpg is missing, and PROIDENTITY_BACKUP_GPG_KEY needs it."
    [ -r "$gpg_key" ] || refuse "$gpg_key can't be read."
  fi
  umask 077
  mkdir -p "$1"
  folder="$(readlink -f "$1")"
  only_root "$folder" || refuse "others than root can change the folder $1 or one above it, so nothing secret goes there. Take another one, for example /var/backups/proidentity."
  part=""
  tmp="$(mktemp -d /var/tmp/proidentity.XXXXXX)"
  trap 'rm -rf "$tmp"; [ -z "$part" ] || rm -f "$part"' EXIT
  trap 'exit 1' HUP INT TERM
  file="$tmp/proidentity-$(date +%Y%m%d-%H%M%S).tar.gz"
  # Two in one second would have one name, and restore makes one just before it reads another.
  while [ -e "$folder/${file##*/}" ] || [ -e "$folder/${file##*/}.gpg" ]; do
    sleep 1
    file="$tmp/proidentity-$(date +%Y%m%d-%H%M%S).tar.gz"
  done

  echo "Copying the database"
  # Into a file first: piped on, half a database would look like a whole one.
  db mariadb-dump --single-transaction --add-drop-database --databases "$db_name" >"$tmp/proidentity.sql" </dev/null ||
    refuse "the database can't be copied, so there is no backup."
  tail -n 5 "$tmp/proidentity.sql" | grep -q '^-- Dump completed' || refuse "the copy of the database isn't complete, so there is no backup."

  echo "Copying settings and files"
  version_here > "$tmp/version"
  key_name="$(no_pattern "${key##*/}")"
  real="$(readlink -f "$key" || echo "$key")"
  real_name="$(no_pattern "${real##*/}")"
  same="$real" # the key under any other name
  [ -e "$same" ] || same=/dev/null
  without_key() { # FOLDER ACTION: what is in it, but not what a restore that broke off has left
    find "$1" -mindepth 1 ! -name 'storage.key*' ! -name "$key_name*" ! -name "$real_name*" ! -samefile "$same" ! -path '*/.restore.*' "$2"
  }
  # Here the two folders of the server have the same names with and without Docker.
  mkdir -p "$tmp/root/etc/proidentity" "$tmp/root/var/lib"
  if [ -d "$config_dir" ]; then
    config_real="$(readlink -f "$config_dir")"
    (cd "$config_dir" && without_key . -print) | while IFS= read -r file_here; do
      to="$tmp/root/etc/proidentity/$file_here"
      if [ -L "$config_dir/$file_here" ]; then
        [ ! "$config_dir/$file_here" -ef "$same" ] || continue
        # What lies elsewhere may be a file that nobody expects in a backup.
        leads="$(readlink -f "$config_dir/$file_here")"
        case "$leads" in "$config_real"/*) ;; *) leads="" ;; esac
        if [ ! -f "$leads" ]; then
          echo "Not in the backup, because it is a link to another place: $config_dir/${file_here#./}" >&2
          continue
        fi
      fi
      if [ -d "$config_dir/$file_here" ]; then
        mkdir -p "$to"
      else
        mkdir -p "$(dirname "$to")"
        sed -E "s/^([[:space:]-]*${secret}[[:space:]]*[:=]).*/\\1/" "$config_dir/$file_here" > "$to" && chmod --reference="$config_dir/$file_here" "$to" || exit 1
      fi
    done || refuse "the settings can't be read, so there is no backup."
  fi
  ln -s "$beside" "$tmp/root/var/lib/proidentity"
  (cd "$tmp/root" && without_key etc/proidentity/ -print0) > "$tmp/list"
  [ ! -d "$beside" ] || (cd "$tmp/root" && without_key var/lib/proidentity/ -print0) >> "$tmp/list"
  # tar ends with 1 if a file has changed just now, for example a log.
  tar -czf "$file" --no-recursion --null -C "$tmp" version proidentity.sql -C "$tmp/root" -T "$tmp/list" || [ "$?" = 1 ] ||
    refuse "the files of the server can't be read, so there is no backup."
  names="$(tar -tzf "$file")" || refuse "the backup can't be read again, so it was deleted."
  case "$names" in
    *storage.key*) refuse "the storage key got into the backup, so it was deleted." ;;
  esac
  if [ -n "$gpg_key" ]; then
    gpg --batch --yes --quiet --recipient-file "$gpg_key" --output "$file.gpg" --encrypt "$file"
    file="$file.gpg"
  fi
  part="$(mktemp "$folder/.proidentity.XXXXXX")" && cat "$file" > "$part" && mv -T "$part" "$folder/${file##*/}" || refuse "there is no room for the backup in $1."
  cat <<EOF

Backup: $1/${file##*/}

EOF
  if [ ! -e "$key" ]; then
    cat <<EOF
This version doesn't encrypt its secrets yet: whoever has this file can read 2FA secrets and VPN
keys in it. Keep it where nobody else gets to it, and delete it as soon as you don't need it.
EOF
    return
  fi
  cat <<EOF
It can't be used without the storage key, and that isn't in it. Keep a copy of the key
in another place. Once is enough:
$copy_key
EOF
  [ -n "$gpg_key" ] || cat <<EOF
Encrypt the backup before you take it away from this machine. Without the storage key nobody
can read 2FA secrets and VPN keys in it, but names, addresses and password hashes of all users,
and the keys of this server's certificate and of remote management.
EOF
}

# only_root FOLDER: nobody else can put a file or a link into it, or another folder in its place. One like /tmp, where everybody can write
# but only the owner can rename, is fine: names in there can't be guessed.
only_root() {
  local at="$1" owner group mode
  while :; do
    # shellcheck disable=SC2046
    set -- $(stat -c '%u %g %a' "$at")
    owner="$1" group="$2" mode="$((0$3))"
    [ "$owner" = 0 ] || return 1
    if [ $((mode & 01000)) = 0 ]; then
      [ $((mode & 02)) = 0 ] || return 1
      [ $((mode & 020)) = 0 ] || [ "$group" = 0 ] || return 1
    fi
    [ "$at" != / ] || return 0
    at="$(dirname "$at")"
  done
}

server_off() { if [ "$kind" = native ]; then systemctl stop "$service_name.service"; else docker stop proidentity-server >/dev/null; fi; }

# server_on starts it. With Docker the container is made anew, because only then it takes its settings.
server_on() {
  if [ "$kind" = native ]; then
    systemctl reset-failed "$service_name.service" 2>/dev/null || true
    systemctl start "$service_name.service" || true
  else
    "$compose_dir/up.sh" --no-build >/dev/null || true
  fi
}

# fits VALUE < KEY: ends with 1 if this isn't the storage key of the database that has this value.
fits() {
  if [ "$kind" = native ]; then
    "$program" storage-key fits "$1"
  else
    docker run --rm -i --network none --entrypoint /app/proidentity "$(docker inspect -f '{{.Image}}' proidentity-server)" storage-key fits "$1"
  fi
}

# encrypts: a backup from before 0.7.39 has its secrets readable, and the server refuses such a database unless somebody says that it is right.
encrypts() {
  if [ "$kind" = native ]; then
    "$program" storage-key encrypt "$config_dir/config.yaml"
  else
    # shellcheck disable=SC2016
    sh -c '. "$(dirname "$0")/common.sh"; compose run --rm --no-deps proidentity storage-key encrypt' "$compose_dir/up.sh"
  fi
}

# whole_database FILE: a copy of the database that didn't break off.
whole_database() { tail -n 5 "$1" 2>/dev/null | grep -q '^-- Dump completed'; }

# What restore puts aside until the new server answers: the files of the server in $aside, on the same disk, and in $aside_config settings
# and key. "whole" says that all of it is there, and "moved" that the files aren't in their place any more.
aside_places() {
  aside="$beside/.restore.before"
  aside_config="$config_dir.before-restore"
}

forget_aside() { rm -rf "$aside" "$aside_config"; }

# puts_aside: everything that can be copied, while nothing has changed yet.
puts_aside() {
  forget_aside
  mkdir -p "$aside/files" "$aside_config/config" || return 1
  if ! db mariadb-dump --single-transaction --add-drop-database --databases "$db_name" >"$aside/database.sql" </dev/null || ! whole_database "$aside/database.sql"; then
    rm -f "$aside/database.sql"
    [ "$anyway" = 1 ] || return 1
  fi
  [ ! -d "$config_dir" ] || cp -a "$config_dir/." "$aside_config/config/" || return 1
  [ ! -f "$settings" ] || cp -p "$settings" "$aside_config/settings" || return 1
  [ ! -f "$key" ] || cp -p "$key" "$aside_config/key" || return 1
  touch "$aside/whole" && sync
}

# files_of ACTION...: find for what lies in the folder of the server, without our own folders there.
files_of() { find "$beside" -mindepth 1 -maxdepth 1 ! -name '.restore.*' "$@"; }

# puts_back undoes what restore has done. It can be started again if it breaks off, too.
puts_back() {
  server_off || true
  if [ -e "$aside/moved" ]; then
    files_of -exec rm -rf {} + && rm "$aside/moved" || return 1
  fi
  find "$aside/files" -mindepth 1 -maxdepth 1 -exec mv -t "$beside" {} + || return 1
  if [ "$kind" = native ]; then cp -a "$aside_config/config/." "$config_dir/" || return 1; fi
  if [ -f "$aside_config/settings" ]; then cat "$aside_config/settings" > "$settings" || return 1; fi
  if [ -f "$aside_config/key" ]; then cp -p "$aside_config/key" "$key" || return 1; fi
  if [ -f "$aside/database.sql" ]; then
    db mariadb < "$aside/database.sql" || return 1
  else # --anyway
    echo "The database couldn't be saved before, so it is as the restore has left it." >&2
  fi
  forget_aside
  server_on
}

# replaces NEW: from here on something changes.
replaces() {
  files_of -exec mv -t "$aside/files" {} + && touch "$aside/moved" || return 1
  if [ -d "$1/var/lib/proidentity" ]; then
    find "$1/var/lib/proidentity" -mindepth 1 -maxdepth 1 -exec mv -t "$beside" {} + || return 1
  fi
  # The secrets of this machine stand in proidentity.env, so that one stays as it is, and the two lines with secrets in config.yaml, too.
  if [ "$kind" = native ] && [ -d "$1/etc/proidentity" ]; then
    if [ -f "$1/etc/proidentity/config.yaml" ]; then
      awk 'NR == FNR { if ($1 == "dsn:" || $1 == "jwt_secret:") own[$1] = $0; next } $1 in own { print own[$1]; next } { print }' \
        "$config_dir/config.yaml" "$1/etc/proidentity/config.yaml" > "$1/config.yaml" && cat "$1/config.yaml" > "$config_dir/config.yaml" || return 1
    fi
    rm -f "$1/etc/proidentity/proidentity.env" "$1/etc/proidentity/docker.env" "$1/etc/proidentity/config.yaml"
    cp -R --preserve=mode,timestamps "$1/etc/proidentity/." "$config_dir/" || return 1
  fi
  # Whoever was signed out after the backup was made must not be signed in again, and only a new secret ends all of them.
  { grep -v '^[[:space:]]*PROIDENTITY_JWT_SECRET=' "$settings"; echo "PROIDENTITY_JWT_SECRET=$(random_alnum 64)"; } > "$tmp/settings"
  cat "$tmp/settings" > "$settings" && install -m 0600 "$tmp/storage.key" "$key" && db mariadb --sandbox < "$1/proidentity.sql" || return 1
  [ -n "$value" ] || encrypts
}

# restore FILE: the server becomes what it was when the file was made. First comes everything that can fail, and only then something changes.
# What was here is only put aside until the new server answers. If it doesn't, all of it comes back.
restore() {
  local file names was installed new_key value anyway=0 size
  [ -f "$1" ] || refuse "there is no file $1"
  [ "${2:-}" != --anyway ] || anyway=1
  file="$(readlink -f "$1")"
  case "$file" in
    *.gpg) refuse "decrypt it first: gpg --output backup.tar.gz --decrypt $file" ;;
  esac
  names="$(tar -tzf "$file" 2>/dev/null)" || refuse "$file can't be read as a backup, or a part of it is missing."
  printf '%s\n' "$names" | grep -qx proidentity.sql || refuse "$file isn't a backup of this program. For older ones see docs/backup.md, \"By hand\"."
  knows_places
  aside_places
  if [ "$kind" = clone ] && [ ! "$own_folder/docker" -ef "$compose_dir" ]; then
    refuse "this server was built from its source. Restore it with the script there: sudo sh $(dirname "$compose_dir")/install-release.sh restore $file"
  fi
  if [ -e "$aside/whole" ]; then
    echo "An earlier restore broke off halfway. First everything goes back to how it was before that."
    trap '' HUP INT PIPE TERM
    puts_back || lies_aside
    answers || true
    trap - HUP INT PIPE TERM
  fi
  was="$(tar -xzOf "$file" version 2>/dev/null || true)"
  installed="$(version_here)"
  if [ -n "$was" ] && [ -n "$installed" ] && version_gt "$installed" "$was"; then
    refuse "this backup is from version $was, and version $installed is installed. First: sudo proidentity update"
  fi
  new_key="$(dirname "$file")/storage.key"
  [ -f "$new_key" ] || new_key="$key"
  [ -f "$new_key" ] || refuse "the storage key is missing. Put it beside the backup, under the name storage.key."
  # Whoever could change the backup must not become root here: neither by a line in the database that starts a program, which this
  # sandbox refuses, nor by a file with rights of its own (below).
  db mariadb --sandbox --help >/dev/null 2>&1 </dev/null || refuse "the MariaDB client here is too old to restore a backup safely. Update the package mariadb-client."

  umask 077
  if [ "$anyway" = 0 ]; then
    echo "Saving what is here now, in /var/backups/proidentity"
    (backup /var/backups/proidentity) >/dev/null || refuse "What is here now can't be saved. To replace it all the same, write --anyway behind the file."
  fi

  echo "Checking $file"
  unpacked="" # not "local", because it is needed at the very end
  tmp="$(mktemp -d /run/proidentity.XXXXXX)" # in memory, because of the key
  trap 'rm -rf "$tmp"; [ -z "$unpacked" ] || rm -rf "$unpacked"' EXIT
  trap 'exit 1' HUP INT TERM
  cp "$new_key" "$tmp/storage.key"
  [ -d "$beside" ] || install -d -m 0755 "$beside"
  rm -rf "$beside"/.restore.*
  unpacked="$(mktemp -d "$beside/.restore.XXXXXX")" # on the disk of the server's files, so that later only names change
  size="$(tar -tvzf "$file" | awk '{ sum += $3 } END { print int(sum / 1048576) + 200 }')"
  [ "$(df -Pm "$beside" | awk 'NR == 2 { print $4 }')" -ge "$size" ] || refuse "there isn't enough free space in $beside: this needs $size MB."
  tar -xzf "$file" -C "$unpacked" || refuse "$file can't be unpacked, see above."
  [ -z "$(find "$unpacked" \( ! -type d -perm /6000 -o -type b -o -type c \) -print -quit)" ] || refuse "in $file there is a file that gives others the rights of root. We put none there, so somebody has changed it."
  whole_database "$unpacked/proidentity.sql" || refuse "the database in $file isn't complete."
  [ "$(grep -m 1 '^USE ' "$unpacked/proidentity.sql")" = "USE \`$db_name\`;" ] || refuse "the database in $file has another name than the one of this server, $db_name. See docs/backup.md, \"By hand\"."
  value="$(sed -n "s|.*'storage_key_check','\(enc:v1:[A-Za-z0-9+/=]*\)'.*|\1|p" "$unpacked/proidentity.sql" | head -n 1)"
  if [ -n "$value" ]; then
    fits "$value" < "$tmp/storage.key" || [ "$?" != 1 ] || refuse "the storage key $new_key belongs to another backup."
  fi

  echo "Restoring $file"
  # From here on it goes on to its end, also without the connection from which it was started.
  trap '' HUP INT PIPE TERM
  server_off
  if ! puts_aside; then
    forget_aside
    server_on
    refuse "what is here now can't be put aside, see above."
  fi
  # Another key that was here is kept: the backup from just now needs it.
  if [ -f "$key" ] && ! cmp -s "$key" "$tmp/storage.key"; then
    mkdir -p "$config_dir/keys-before"
    cp "$key" "$config_dir/keys-before/storage.key.$(date +%Y%m%d-%H%M%S)"
  fi
  if replaces "$unpacked"; then
    server_on
    if answers; then
      forget_aside
      echo ""
      echo "Restored. The server runs. Everybody signs in once more."
      if [ "$kind" != clone ] && ! tar -xzOf "$file" "etc/proidentity/${settings##*/}" 2>/dev/null | same_settings; then
        echo "The old server had other settings, for example for a web proxy. Compare them with $settings:"
        echo "  sudo tar -xzOf $file etc/proidentity/${settings##*/}"
      fi
      return
    fi
  fi
  echo "ERROR: that didn't work, see above. What was here before comes back." >&2
  puts_back || lies_aside
  if answers; then echo "The server runs as before, with its own data." >&2; else echo "Everything is as before, but the server doesn't answer." >&2; fi
  exit 1
}

lies_aside() {
  echo "ERROR: that didn't work either, see above. Nothing is lost: what was here lies in $aside and $aside_config." >&2
  echo "When the cause is gone, the same command first puts it back." >&2
  exit 1
}

# same_settings compares the old settings with those here, without what each machine has for itself.
same_settings() {
  local own
  own="^$secret=|^(PROIDENTITY_HTTPS_PORT|PROIDENTITY_REMOTE_BIND|PROIDENTITY_[A-Z]*_MEMORY|MYSQL_[A-Z_]*|WG_ADMIN_[A-Z]*)=|^#|^\$"
  [ "$(grep -Ev "$own" | sort)" = "$(grep -Ev "$own" "$settings" | sort)" ]
}

# answers waits up to two minutes, because the server applies database changes first. If it has ended by itself, for example because
# the storage key is a wrong one, its last words say why.
answers() {
  local port waited ended ended_before
  port="$(setting_of PROIDENTITY_HTTP_PORT)"
  waited=0
  until curl -fs --noproxy '*' -o /dev/null "http://127.0.0.1:${port:-8080}/api/v1/info"; do
    waited=$((waited + 1))
    if [ "$(here)" = native ]; then
      ended="$(systemctl show "$service_name.service" -p NRestarts --value)"
    else
      ended="$(docker inspect -f '{{.RestartCount}}' proidentity-server 2>/dev/null)"
    fi
    [ "$waited" -gt 1 ] || ended_before="${ended:-0}" # those of an earlier try
    if [ "${ended:-0}" -gt "$ended_before" ] || [ "$waited" -ge 120 ]; then
      if [ "$(here)" = native ]; then
        journalctl -u "$service_name.service" -n 5 -o cat --no-pager >&2 || true
      else
        docker logs --tail 5 proidentity-server >&2 || true
      fi
      return 1
    fi
    sleep 1
  done
}

refuse() {
  echo "ERROR: $*" >&2
  echo "Nothing was changed." >&2
  exit 1
}

# The version becomes part of addresses and file names.
is_version() {
  case "$1" in
    *[!0-9.]*) return 1 ;;
  esac
  printf '%s\n' "$1" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+'
}

version_gt() {
  [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n 1)" = "$2" ]
}

# A signed date that long ago can mean that somebody holds newer releases back.
older_than_60_days() {
  [ $(($(date +%s) - $(date -d "$1" +%s))) -gt 5184000 ]
}

# Since 0.7.40 the installed program checks packages itself. It knows withdrawn
# keys, and needs no OpenSSL.
program_checks() {
  [ -x "$program" ] && [ "$("$program" release-check --supported 2>/dev/null)" = "1" ]
}

# get ADDRESS FILE: ends with 1 if there is no such file. Another error of the server
# says nothing about the file.
get() {
  rc=0
  # Somebody who waits for the large file sees how far it is.
  shows="-sS"
  case "$2" in *.tar.gz) [ ! -t 2 ] || shows="-#" ;; esac
  status="$(curl -fL "$shows" -w '%{http_code}' "$1" -o "$2")" || rc=$?
  case "$rc $status" in
    "0 "*) ;;
    "22 404"|"37 "*) return 1 ;;
    *) refuse "$1 can't be downloaded." ;;
  esac
}

signed_date() {
  sed -n 's/^date:20:\(20[0-9][0-9]-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]Z\)$/\1/p' "$1"
}

line() { printf '%s:%s:%s\n' "$1" "${#2}" "$2"; }

# check_package PACKAGE VERSION SYSTEM TEXT SIGS, in the download folder: a first
# installation has only OpenSSL. The expected text is made here and compared byte
# by byte, so a wrong product, system, version, file or checksum needs no rule of
# its own. Ends with 3 if the key is unknown.
check_package() {
  if [ -z "$release_key" ] || [ -z "$release_key_id" ]; then
    echo "ERROR: this copy of the script has no release key, so it isn't from a release." >&2
    return 1
  fi
  if ! openssl pkeyutl -help 2>&1 | grep -q -e '-rawin'; then
    echo "ERROR: $(openssl version 2>/dev/null || echo "OpenSSL (missing here)") can't check the signature. It needs version 3.0, as in Debian 12 or Ubuntu 22.04." >&2
    return 1
  fi
  [ "$(awk '$1 == "key" { print $2; exit }' "$5")" = "$release_key_id" ] || return 3
  printf '%s\n' "$release_key" > key.pem
  awk '$1 == "ed25519" { print $2; exit }' "$5" | base64 -d > sig.bin 2>/dev/null || true
  if ! openssl pkeyutl -verify -pubin -inkey key.pem -rawin -in "$4" -sigfile sig.bin >/dev/null 2>&1; then
    echo "ERROR: the signature is missing or wrong." >&2
    return 1
  fi
  {
    echo proidentity-server-release-v1
    line system "$3"
    line version "$2"
    line date "$(signed_date "$4")"
    line file "$1"
    line size "$(wc -c < "$1" | tr -d ' ')"
    line sha256 "$(sha256sum "$1" | cut -d ' ' -f 1)"
  } > expected.txt
  if ! cmp -s expected.txt "$4"; then
    echo "ERROR: the signature is for another package. Signed was:" >&2
    cat "$4" >&2
    echo "But this package is:" >&2
    cat expected.txt >&2
    return 1
  fi
}

unknown_key() {
  if program_checks; then
    cat >&2 <<EOF
ERROR: This package is signed with a key that this server doesn't know. Either
ProIdentity has replaced its keys, or the package is false. If the keys were
replaced, you have received a mail with a code, and the same code stands on
$website. Without this code, don't go on, and tell us. With it,
run: sudo $install_dir/update-release.sh --recover
EOF
  else
    cat >&2 <<EOF
ERROR: This package is signed with a key that this script doesn't know. Either the
script is from another release, or the package is false. Load the script again, as
in the instructions, and don't name a version. If that doesn't help, tell us.
EOF
  fi
  echo "Nothing was changed." >&2
  exit 3
}

# fetch FOLDER puts package, text and signatures into FOLDER, checks them, and only
# then unpacks the package to FOLDER/package.
fetch() {
  system="$target_os-$target_arch"
  name="ProIdentity-Access-Server-$version-$system"
  address="${PROIDENTITY_RELEASE_BASE:-https://github.com/$repo/releases/download}/v$version"

  echo "Downloading $name.tar.gz"
  if ! get "$address/$name.tar.gz" "$1/$name.tar.gz"; then
    [ "$version" != "$release_version" ] || refuse "Version $version isn't public yet. Try again in a few minutes."
    refuse "there is no version $version at $address"
  fi
  for file in "$name.release.txt" "$name.release.sig"; do
    get "$address/$file" "$1/$file" ||
      refuse "version $version has no signature of ProIdentity. Versions before 0.7.40 have none and can't be installed any more."
  done

  result=0
  if program_checks; then
    "$program" release-check ${new_key_code:+--new-key "$new_key_code"} \
      "$1/$name.tar.gz" "$version" "$system" "$1/$name.release.txt" "$1/$name.release.sig" || result=$?
  elif [ -n "$new_key_code" ]; then
    refuse "the installed program can't check a new key. Only versions from 0.7.40 on can."
  else
    (cd "$1" && check_package "$name.tar.gz" "$version" "$system" "$name.release.txt" "$name.release.sig") || result=$?
  fi
  case "$result" in
    0) ;;
    3) unknown_key ;;
    *) refuse "the package of version $version is refused." ;;
  esac
  release_day="$(signed_date "$1/$name.release.txt")"
  release_day="${release_day%T*}"

  mkdir "$1/package"
  # Without these options tar, started as root, keeps the owners and rights that
  # the packer had.
  tar --no-same-owner --no-same-permissions -xzf "$1/$name.tar.gz" -C "$1/package" ||
    refuse "the package can't be unpacked to $1. Is the disk full?"
}

# Runs however this script ends: no half files stay, and the person knows where the
# installation stands.
at_end() {
  set +e
  trap '' HUP INT PIPE TERM
  rm -rf "$tmp" "$new"
  rm -f "$unit.new" "$config_dir/config.yaml.new" "$config_dir/proidentity.env.new"
  case "$step" in
    copying)
      echo "ERROR: the installation was broken off. Nothing was changed." >&2
      ;;
    placed)
      echo "ERROR: the installation of version $version was broken off halfway. Run this script" >&2
      echo "again to finish it." >&2
      ;;
    asked)
      echo ""
      echo "Installed, but the database isn't set up."
      by_hand
      ;;
  esac
}

# All of it stands in a function that is started last: of a file that was loaded only
# halfway, nothing runs.
main() {
  case "${1:-}" in
    -h|--help|help) usage; exit 0 ;;
  esac
  if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: run as root, with sudo in front." >&2
    exit 1
  fi

  fetch_folder=""
  new_key_code=""
  word=""
  case "${1:-}" in
    --fetch)
      if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
        usage
        exit 1
      fi
      fetch_folder="$(cd -P "$2" && pwd)"
      new_key_code="${5:-}"
      shift 2
      ;;
    */*) ;; # OWNER/REPO, as older guides call it
    "") word="ask" ;;
    *)
      word="${1#--}"
      shift
      ;;
  esac
  # A file or folder may be named from where somebody is.
  named="${1:-}"
  case "$named" in
    ""|/*) ;;
    *) named="$PWD/$named" ;;
  esac

  own_folder="$(cd -P "$(dirname "$0")" 2>/dev/null && pwd)" || own_folder=""

  # Programs before 0.7.40 take the word release-check for a settings file in the
  # current folder, and anybody could have put one there.
  cd /

  if [ -n "$word" ]; then
    repo="${PROIDENTITY_REPO:-Pro-IT-Services/ProIdentity-Access}"
    version="$release_version"
  else
    repo="$1"
    version="${2:-$release_version}"
  fi
  target_os="${PROIDENTITY_SERVER_OS:-linux}"
  target_arch="${PROIDENTITY_SERVER_ARCH:-amd64}"
  install_dir="${PROIDENTITY_INSTALL_DIR:-/opt/proidentity}"
  config_dir="${PROIDENTITY_CONFIG_DIR:-/etc/proidentity}"
  service_name="${PROIDENTITY_SERVICE_NAME:-proidentity}"
  program="$install_dir/bin/proidentity"
  new="$install_dir/.new"
  unit="/etc/systemd/system/$service_name.service"
  website="https://access.proidentity.cloud"

  export LC_ALL=C
  # The package has 280 MB with what comes out of it, and on newer systems /tmp lies in memory.
  export TMPDIR="${TMPDIR:-/var/tmp}"
  [ "$word" != ask ] || choose
  case "$word" in
    "") ;;
    native)
      if [ -n "$(here)" ]; then
        updates
        exit 0
      fi
      prepares 900 2500 || exit 1
      ;;
    docker) with_docker "$@"; exit 0 ;;
    scanner)
      if [ "$(here)" = docker ] && [ "$#" -gt 0 ]; then exec "$install_dir/docker/scanner.sh" "$@"; fi
      cat <<EOF
The Access app has the line for it, because it needs the address of your server and a code:
page Remote management, Add a device, Scanner. Copy the whole line and run it on this machine.
It needs Debian or Ubuntu, 4 GB of memory and 10 GB of free disk space. ARM is fine, too.
EOF
      exit 0
      ;;
    update) updates "$@"; exit 0 ;;
    backup) backup "${named:-/var/backups/proidentity}"; exit 0 ;;
    restore)
      [ -n "$named" ] || { usage; exit 1; }
      restore "$named" "${2:-}"
      exit 0
      ;;
    restart)
      case "$(here)" in
        native) systemctl restart "$service_name.service" ;;
        docker) "$install_dir/docker/up.sh" --no-build >/dev/null ;;
        *) refuse "there is no server on this machine yet." ;;
      esac
      answers || { echo "ERROR: the server doesn't answer. Look with: sudo proidentity status" >&2; exit 1; }
      status
      exit 0
      ;;
    status) status; exit 0 ;;
    remote)
      case "$(here):${1:-}" in
        docker:on|docker:off|docker:outside|docker:status) exec "$install_dir/docker/remote.sh" "$@" ;;
      esac
      server remote "$@"
      exit 0
      ;;
    https-code|storage-key) server "$word" "$@"; exit 0 ;; # words of the program
    *) usage; exit 1 ;;
  esac
  require_cmd curl
  require_cmd sha256sum
  require_cmd sort
  require_cmd tar
  is_version "$version" || refuse "\"$version\" isn't a version."

  if [ -n "$fetch_folder" ]; then
    fetch "$fetch_folder"
    echo "The signature is good: version $version of $release_day"
    exit 0
  fi

  require_cmd systemctl
  require_cmd flock

  begins

  installed=""
  if [ -f "$install_dir/VERSION" ]; then
    installed="$(tr -d ' \t\r\n' < "$install_dir/VERSION")"
  fi
  older="0"
  if [ -n "$installed" ] && version_gt "$version" "$installed"; then
    older="1"
    if [ "$#" -lt 2 ]; then
      refuse "version $installed is installed, and this script would install the older version $version. For the newest one: sudo $install_dir/update-release.sh"
    fi
  fi

  step="loading"
  tmp="$(mktemp -d)"
  trap at_end EXIT
  trap 'exit 1' HUP INT TERM
  fetch "$tmp"

  echo "Installing version $version of $release_day"
  if [ "$older" = "1" ]; then
    echo "Version $installed was installed. The database doesn't go back with the program:"
    echo "also restore the backup you made before the update to $installed."
  fi

  # As in the updater: whatever needs space comes first, beside the old files. After
  # that only names change, so a full disk leaves no half program.
  step="copying"
  # The updater starts only from a folder that belongs to root.
  install -d -o root -g root -m 0755 "$install_dir" "$install_dir/bin"
  [ -d "$config_dir" ] || install -d -m 0755 "$config_dir"
  rm -rf "$new"
  install -d -m 0755 "$new" "$new/migrations"
  install -m 0755 "$tmp/package/bin/proidentity" "$new/proidentity"
  cp -R "$tmp/package/migrations/." "$new/migrations/"
  if [ -d "$tmp/package/agents" ]; then
    cp -R "$tmp/package/agents" "$new/agents"
  fi
  for script in install-release.sh update-release.sh; do
    if [ -f "$tmp/package/$script" ]; then
      install -m 0755 "$tmp/package/$script" "$new/$script"
    fi
  done
  if [ -f "$tmp/package/systemd/proidentity.service" ]; then
    install -m 0644 "$tmp/package/systemd/proidentity.service" "$unit.new"
  fi
  printf "%s\n" "$version" > "$new/VERSION"

  # Neither a lost connection nor Ctrl+C leaves files of two versions. Without its
  # terminal any output would end the script, so this shows nothing but errors.
  trap '' HUP INT PIPE TERM
  step="placed"
  if ! mv -f "$new/proidentity" "$install_dir/bin/proidentity"; then
    step="copying"
    exit 1
  fi
  for folder in migrations agents; do
    if [ -d "$new/$folder" ]; then
      rm -rf "${install_dir:?}/$folder"
      mv "$new/$folder" "$install_dir/$folder"
    fi
  done
  for script in install-release.sh update-release.sh; do
    if [ -f "$new/$script" ]; then
      mv -f "$new/$script" "$install_dir/$script"
    fi
  done
  if [ -f "$unit.new" ]; then
    mv -f "$unit.new" "$unit"
  fi
  mv -f "$new/VERSION" "$install_dir/VERSION"
  systemctl daemon-reload
  systemctl enable --quiet "$service_name.service"
  trap 'exit 1' HUP INT TERM

  [ -e /usr/local/bin/proidentity ] || ln -s "$install_dir/install-release.sh" /usr/local/bin/proidentity

  fresh=0
  if [ ! -f "$config_dir/config.yaml" ]; then
    fresh=1
    install -m 0640 "$tmp/package/config.example.yaml" "$config_dir/config.yaml.new"
    mv "$config_dir/config.yaml.new" "$config_dir/config.yaml"
    echo "Wrote $config_dir/config.yaml"
  fi

  https_port=0
  state=""
  if [ ! -f "$config_dir/proidentity.env" ]; then
    https_port="$(own_https)"
    jwt_secret="$(random_secret)"
    admin_pass="$(random_secret | cut -c 1-24)"
    db_name="${PROIDENTITY_DATABASE_NAME:-proidentity}"
    db_user="${PROIDENTITY_DATABASE_USER:-proidentity_$(random_alnum 8)}"
    db_pass="${PROIDENTITY_DATABASE_PASS:-$(random_alnum 32)}"
    db_host="${PROIDENTITY_DATABASE_HOST:-127.0.0.1:3306}"
    db_dsn="${PROIDENTITY_DATABASE_DSN:-$db_user:$db_pass@tcp($db_host)/$db_name}"
    case "$db_name" in
      ""|*[!A-Za-z0-9_]*)
        echo "ERROR: PROIDENTITY_DATABASE_NAME may contain only letters, numbers, and underscores." >&2
        exit 1
        ;;
    esac
    case "$db_user" in
      ""|*[!A-Za-z0-9_]*)
        echo "ERROR: PROIDENTITY_DATABASE_USER may contain only letters, numbers, and underscores." >&2
        exit 1
        ;;
    esac
    case "$db_pass" in
      ""|*[!A-Za-z0-9_.-]*)
        echo "ERROR: PROIDENTITY_DATABASE_PASS may contain only letters, numbers, dot, underscore, and dash." >&2
        exit 1
        ;;
    esac
    cat > "$config_dir/proidentity.env.new" <<EOF
PROIDENTITY_JWT_SECRET=$jwt_secret
PROIDENTITY_DATABASE_DSN=$db_dsn
PROIDENTITY_HTTPS_PORT=$https_port
PROIDENTITY_TRUSTED_PROXIES=${PROIDENTITY_TRUSTED_PROXIES:-}
PROIDENTITY_TRUST_LOOPBACK_PROXY=${PROIDENTITY_TRUST_LOOPBACK_PROXY:-1}
PROIDENTITY_DISABLE_X_FORWARDED_FOR=${PROIDENTITY_DISABLE_X_FORWARDED_FOR:-}
PROIDENTITY_TRUST_FORWARDED_HEADER=${PROIDENTITY_TRUST_FORWARDED_HEADER:-}
WG_ADMIN_USER=admin
WG_ADMIN_PASS=$admin_pass
WG_ADMIN_EMAIL=admin@localhost
EOF
    chmod 0600 "$config_dir/proidentity.env.new"
    mv "$config_dir/proidentity.env.new" "$config_dir/proidentity.env"
    echo "Wrote $config_dir/proidentity.env"
    step="asked"
    if [ "$fresh" = 1 ] && offers && sets_up_database; then
      state="failed"
      step="done"
      ! starts || state="runs"
    else
      step="done"
      by_hand
    fi
  fi

  step="done"
  echo ""
  if [ "$state" = runs ]; then
    echo "Install complete. The server runs."
    where
    first_words "$admin_pass"
  elif [ "$state" = failed ]; then
    echo "Installed, and the database is there, but the server doesn't answer yet."
  else
    cat <<EOF
Install complete.

Before starting the service:
  1. Create the MariaDB database and user. Their names and the password stand in
     $config_dir/proidentity.env, which counts before config.yaml.
  2. Only with a web proxy in front: let it forward to http://127.0.0.1:8080, and
     set PROIDENTITY_HTTPS_PORT=0 in $config_dir/proidentity.env.
  3. Only if you move an existing server here: put its storage key in
     $config_dir/storage.key (owner root, mode 0600). Its database can't be
     used without it.

Start when ready:
  systemctl start $service_name
  systemctl status $service_name --no-pager
EOF
  fi
  if [ "$state" != runs ]; then
    cat <<EOF

The first start makes $config_dir/storage.key. It encrypts the secrets in the
database. Copy this file to a safe place, apart from the database backups:
without it, everyone has to set up 2FA and devices again.

EOF
    if [ "$https_port" != 0 ]; then
      echo "Once it runs:"
      where
      echo ""
    fi
    if [ -n "$state" ]; then
      first_words "$admin_pass"
    else
      echo "To update later: sudo proidentity update"
    fi
  fi
  if older_than_60_days "$release_day"; then
    echo "This release is from $release_day. Compare with the version on $website."
  fi
  if [ -z "$state" ] && systemctl is-active --quiet "$service_name.service"; then
    echo "The service still runs the old version. Restart it with: systemctl restart $service_name"
  fi
}

main "$@"
