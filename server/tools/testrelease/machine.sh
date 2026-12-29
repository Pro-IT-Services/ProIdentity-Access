#!/usr/bin/env bash
# What cases.sh and finished.sh have in common: a machine with a server on it, a stand-in
# for GitHub, and the checks. They load it with ".", and set $tools before.

repo="Pro-IT-Services/ProIdentity-Access"
work="/srv/cases"
base="$work/base"
opt="/opt/proidentity"
etc="/etc/proidentity"
export PROIDENTITY_DATABASE_USER="proidentity" PROIDENTITY_DATABASE_PASS="testpw"
unset PROIDENTITY_RELEASE_BASE
passed=0
said="" # set -u ends the stand-in for GitHub otherwise, if a check fails before the first command
failed=0

# --- the machine ---------------------------------------------------------------

prepare_machine() {
  export DEBIAN_FRONTEND=noninteractive
  # On a machine that has just started, the system itself may use apt for a while.
  apt-get -o DPkg::Lock::Timeout=300 update -qq >/dev/null
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq mariadb-server openssl curl iptables python3 python3-yaml ca-certificates >/dev/null 2>&1 || exit 1
  systemctl start mariadb
  mkdir -p "$base"
  if [ ! -f "$work/github.pem" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=stand-in for GitHub" \
      -addext "subjectAltName=DNS:github.com,DNS:api.github.com" -keyout "$work/key" -out "$work/crt" 2>/dev/null
    cat "$work/key" "$work/crt" > "$work/github.pem"
    cp "$work/crt" /usr/local/share/ca-certificates/standin.crt
    update-ca-certificates >/dev/null 2>&1
  fi
  # A restart of the machine can take this line away, and then the real GitHub is asked.
  grep -q "^127.0.0.1 github.com" /etc/hosts || echo "127.0.0.1 github.com api.github.com" >> /etc/hosts
  trap 'kill $standin' EXIT
  start_standin
}

start_standin() {
  python3 "$tools/standin.py" "$work" "$work/github.pem" &
  standin=$!
  sleep 1
}

name_of() { echo "ProIdentity-Access-Server-$1-linux-amd64"; }

# publish FOLDER VERSION: from now on this is the only and newest release.
publish() {
  rm -rf "$base"
  mkdir -p "$base"
  cp -r "$1" "$base/v$2"
  echo "$2" > "$base/latest"
}

# load_scripts: the commands of the README for first installations, into $scripts.
load_scripts() {
  scripts="$(mktemp -d /root/scripts.XXXXXX)"
  for f in install-release.sh update-release.sh; do
    curl -fsSL -o "$scripts/$f" "https://github.com/$repo/releases/latest/download/$f" || exit 1
  done
}

answers() {
  for _ in $(seq 1 120); do
    curl -fsS -o /dev/null http://127.0.0.1:8080/api/v1/info 2>/dev/null && return 0
    sleep 1
  done
  return 1
}

no_server() {
  systemctl disable --now proidentity >/dev/null 2>&1
  rm -rf "$opt" "$etc" /etc/systemd/system/proidentity.service /usr/local/bin/proidentity
  systemctl daemon-reload
  mariadb -e "DROP DATABASE IF EXISTS proidentity"
}

database() {
  mariadb -e "CREATE DATABASE proidentity CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
    CREATE USER IF NOT EXISTS 'proidentity'@'localhost' IDENTIFIED BY 'testpw';
    GRANT ALL PRIVILEGES ON proidentity.* TO 'proidentity'@'localhost'"
}

save() {
  systemctl stop proidentity
  tar -C / -cf "$work/$1.tar" opt/proidentity etc/proidentity etc/systemd/system/proidentity.service
  mariadb-dump proidentity > "$work/$1.sql"
  systemctl reset-failed proidentity 2>/dev/null
  systemctl start proidentity
}

# server NAME: back to a saved server that is running.
server() {
  no_server
  tar -C / -xpf "$work/$1.tar"
  database
  mariadb proidentity < "$work/$1.sql"
  systemctl daemon-reload
  systemctl reset-failed proidentity 2>/dev/null
  systemctl enable --now proidentity >/dev/null 2>&1
  answers || { echo "the saved server $1 doesn't start"; exit 1; }
}

# --- the checks ----------------------------------------------------------------

# Everything an update could change, except the list of keys: that is kept also if
# the package is refused.
state() {
  find "$opt" "$etc" /etc/systemd/system/proidentity.service \
    \( -type f ! -name release-keys.txt -printf '%p %m %u:%g %s %T@\n' \) -o \( ! -type f -printf '%p %m %u:%g %l\n' \) 2>/dev/null | sort
  find /tmp /var/tmp -maxdepth 1 -name 'tmp.*'
  systemctl show proidentity -p ActiveState -p MainPID -p ExecMainStartTimestampMonotonic
}

pass() { passed=$((passed + 1)); echo "ok    $1"; }
fail() {
  failed=$((failed + 1))
  echo "FAIL  $1: $2"
  printf '%s\n' "$said" | sed 's/^/        /' | tail -n 25
  [ -z "${STOP:-}" ] || exit 1
}

# run COMMAND...: the output in $said, the exit code in $code. $typed is what a
# person types.
typed=""
run() {
  said="$(printf '%s' "$typed" | timeout 180 "$@" 2>&1)"
  code=$?
}

says() { printf '%s\n' "$said" | tr -d '\r' | tr '\n' ' ' | grep -Eq -- "$1"; }

# refused WHAT CODE TEXT COMMAND...: it ends with this code and text, nothing has
# changed, and a server that was running still runs.
refused() {
  what="$1" want="$2" text="$3"
  shift 3
  before="$(state)"
  run "$@"
  if ! printf '%s' "$code" | grep -Eqx "$want"; then fail "$what" "exit code $code, not $want"
  elif ! says "$text"; then fail "$what" "it doesn't say \"$text\""
  elif [ "$(state)" != "$before" ]; then fail "$what" "something has changed: $(diff <(echo "$before") <(state) | head -n 5)"
  elif [ -d "$opt/bin" ] && ! answers; then fail "$what" "the server doesn't answer any more"
  else pass "$what"; fi
}

# updated WHAT VERSION TEXT COMMAND...: afterwards this version runs.
updated() {
  what="$1" want="$2" text="$3"
  shift 3
  run "$@"
  if [ "$code" != 0 ]; then fail "$what" "exit code $code"
  elif ! says "$text"; then fail "$what" "it doesn't say \"$text\""
  elif [ "$(cat "$opt/VERSION")" != "$want" ]; then fail "$what" "VERSION is $(cat "$opt/VERSION")"
  elif ! answers; then fail "$what" "the server doesn't answer"
  elif [ "$("$opt/bin/proidentity" release-check --version | sed -n 's/^Version: //p')" != "$want" ]; then fail "$what" "the program is another version"
  elif [ "$(readlink "/proc/$(systemctl show proidentity -p MainPID --value)/exe")" != "$opt/bin/proidentity" ]; then fail "$what" "the old program still runs"
  else pass "$what"; fi
}

is() {
  what="$1"
  shift
  if "$@"; then pass "$what"; else fail "$what" "not so"; fi
}

local_base() { export PROIDENTITY_RELEASE_BASE="file://$base"; }
github() { unset PROIDENTITY_RELEASE_BASE; }

# old_server FOLDER NAME: installs the release in the folder as it was done then, and
# saves this server.
old_server() {
  old_package="$(basename "$1"/ProIdentity-Access-Server-*-linux-amd64.tar.gz)"
  installs="${old_package#ProIdentity-Access-Server-}"
  installs="${installs%-linux-amd64.tar.gz}"
  no_server
  publish "$1" "$installs"
  rm -rf "$work/oldpackage"
  mkdir -p "$work/oldpackage"
  tar -xzf "$1/$old_package" -C "$work/oldpackage"
  # The installer in the package of 0.7.25 has Windows line endings, its updater not.
  sed -i 's/\r$//' "$work/oldpackage/install-release.sh"
  run sh "$work/oldpackage/install-release.sh" "$repo" "$installs"
  database
  systemctl start proidentity
  is "server $installs, installed with its own installer" answers
  save "$2"
}
