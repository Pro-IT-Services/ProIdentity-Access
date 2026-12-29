#!/usr/bin/env bash
# Installs, updates and refuses releases on this machine, as its admin would do it:
#
#   cases.sh RELEASES OLD README DOCS
#
# RELEASES comes from tools/testrelease and has 0.7.90 (older than 60 days), 0.7.91
# (-agents) and 0.7.92 (-agents -release-key next-release -offline-key next-offline). With
# -relsign the signing tool has signed them, and it has made the new keys too.
# OLD has the package of a real release before 0.7.40 and its list of checksums. README is the
# one of the public repository: each of its commands is run as it stands there, those for Docker
# by everything.sh. DOCS is the folder docs of the server, with the guides beside it.
# ONLY="name name" runs some parts, STOP=1 ends with the first failure.
#
# It needs root, systemd and apt, and changes the machine for good, also its trusted
# certificates: only for machines that are set back afterwards.
set -u

releases="$(realpath "$1")"
old="$(realpath "$2")"
readme="$(realpath "$3")"
docs="$(realpath "$4")"
tools="$(cd "$(dirname "$0")" && pwd)"
old_version="$(basename "$old"/ProIdentity-Access-Server-*-linux-amd64.tar.gz -linux-amd64.tar.gz)"
old_version="${old_version#ProIdentity-Access-Server-}"
new_code="$(cat "$releases/v0.7.92/next-code")" # what the owner writes to the customers
# The same with another last character.
case "$new_code" in *0) wrong_code="${new_code%?}1" ;; *) wrong_code="${new_code%?}0" ;; esac
. "$tools/machine.sh"

# offer VERSION [CASE]: from now on this is the only and newest release, with the
# signatures of a case.
offer() {
  if [ "$1" = "$old_version" ]; then
    publish "$old" "$1"
  else
    publish "$releases/v$1" "$1"
  fi
  if [ -n "${2:-}" ]; then
    cp "$base/v$1/cases/$2.release.txt" "$base/v$1/$(name_of "$1").release.txt"
    cp "$base/v$1/cases/$2.release.sig" "$base/v$1/$(name_of "$1").release.sig"
  fi
}

# refusals WHAT DAMAGED SYSTEM PRODUCT OLDER UNKNOWN COMMAND...: every package that is
# refused, whoever checks. The texts are the ones of the program or of OpenSSL.
refusals() {
  who="$1" damaged="$2" other_system="$3" other_product="$4" older="$5" unknown="$6"
  shift 6
  offer 0.7.91
  rm "$base"/v0.7.91/*.release.sig
  refused "$who: right checksum, no signature" 1 "0.7.91 has no signature of ProIdentity" "$@"
  offer 0.7.91
  printf 'x' | dd of="$base/v0.7.91/$(name_of 0.7.91).tar.gz" bs=1 seek=1000000 conv=notrunc 2>/dev/null
  refused "$who: one byte of the package changed" 1 "$damaged" "$@"
  offer 0.7.91
  printf 'x' >> "$base/v0.7.91/$(name_of 0.7.91).tar.gz"
  refused "$who: package with one byte more" 1 "$damaged" "$@"
  offer 0.7.91 wrong-signature
  refused "$who: signature of another text" 1 "signature is missing or wrong" "$@"
  offer 0.7.91
  : > "$base/v0.7.91/$(name_of 0.7.91).release.sig"
  refused "$who: empty signature file" "[13]" "Nothing was changed" "$@"
  offer 0.7.91 other-system
  refused "$who: package for another system" 1 "$other_system" "$@"
  offer 0.7.91 other-product
  refused "$who: package of another product" 1 "$other_product" "$@"
  offer 0.7.91
  for end in tar.gz release.txt release.sig; do
    cp "$releases/v0.7.90/$(name_of 0.7.90).$end" "$base/v0.7.91/$(name_of 0.7.91).$end"
  done
  refused "$who: older package under a new number" 1 "$older" "$@"
  offer 0.7.91 both-new
  refused "$who: unknown key" 3 "$unknown" "$@"
  offer 0.7.91 skipped
  refused "$who: unknown key, named by an unknown offline key" 3 "$unknown" "$@"
}

# --- the parts -----------------------------------------------------------------

part_first_installation() {
  no_server
  offer 0.7.91
  load_scripts
  local_base
  set -- sh "$scripts/install-release.sh" "$repo"
  refusals "first installation" "the signature is for another package" "system:11:linux-arm64" "proidentity-app-release-v1" "version:6:0.7.90" "key that this script doesn't know" "$@"
  is "first installation: nothing is there after a refusal" [ ! -e "$opt" ]

  rm -rf "$work/fetched"
  mkdir "$work/fetched"
  offer 0.7.91
  run sh "$scripts/install-release.sh" --fetch "$work/fetched" "$repo" 0.7.91
  is "--fetch: the package is there, and nobody but root can change it" \
    eval '[ -f "$work/fetched/package/install-release.sh" ] && [ -z "$(find "$work/fetched/package" ! -user 0 -o -perm /022)" ]'
  is "--fetch: nothing else was done" [ ! -e "$opt" ]
  rm -rf "$work/fetched"

  rm -rf "$base/v0.7.91"
  refused "first installation: the version isn't public yet" 1 "Version 0.7.91 isn't public yet. Try again in a few minutes" "$@"
  refused "first installation: there is no such version" 1 "there is no version 0.7.89" "$@" 0.7.89
  refused "first installation: not a version" 1 "isn't a version" "$@" ../../v0.7.91
  offer "$old_version"
  refused "first installation: a version before 0.7.40" 1 "$old_version has no signature" "$@" "$old_version"
  offer 0.7.91
  sed 's/^release_key_id=.*/release_key_id=/' "$scripts/install-release.sh" > "$work/no-key.sh"
  run sh "$work/no-key.sh" "$repo" 0.7.91
  if [ "$code" = 1 ] && says "no release key, so it isn't from a release"; then pass "a script without a release key"
  else fail "a script without a release key" "exit code $code"; fi
  mkdir -p "$work/openssl1"
  printf '#!/bin/sh\n[ "$1" = version ] && echo "OpenSSL 1.1.1w  11 Sep 2023"\nexit 1\n' > "$work/openssl1/openssl"
  chmod 755 "$work/openssl1/openssl"
  refused "first installation: OpenSSL 1.1.1" 1 "OpenSSL 1.1.1w.*can't check the signature. It needs version 3.0" env PATH="$work/openssl1:$PATH" "$@"

  offer 0.7.90
  load_scripts
  run sh "$scripts/install-release.sh" "$repo"
  if [ "$code" = 0 ] && says "Installing version 0.7.90 of 20" && says "To update later: sudo proidentity update" &&
    says "This release is from 20.*Compare with the version on https://access.proidentity.cloud"; then pass "first installation: names version, day and updater"
  else fail "first installation: names version, day and updater" "exit code $code"; fi
  is "first installation: no word about a running service" eval '! says "still runs the old version"'
  database
  systemctl start proidentity
  is "first installation: the server runs" answers
  is "first installation: 0.7.90 is there" [ "$("$opt/bin/proidentity" release-check --version | sed -n 's/^Version: //p')" = 0.7.90 ]
  is "the scripts belong to root" [ "$(stat -c '%U %a' "$opt" "$opt/install-release.sh" "$opt/update-release.sh" | sort -u)" = "root 755" ]
  save new
  github
}

part_installer_again() {
  server new
  offer 0.7.91
  local_base
  chmod 750 "$etc"
  load_scripts_from 0.7.91
  run sh "$scripts/install-release.sh" "$repo" 0.7.91
  if [ "$code" = 0 ] && [ "$(printf '%s\n' "$said" | tail -n 1)" = "The service still runs the old version. Restart it with: systemctl restart proidentity" ]; then
    pass "installer on a running server: says that the old version still runs"
  else fail "installer on a running server: says that the old version still runs" "exit code $code"; fi
  is "installer: an existing settings folder keeps its rights" [ "$(stat -c %a "$etc")" = 750 ]
  is "installer: the agents of the package are there" [ "$(ls "$opt/agents")" = agent-0.7.91.txt ]
  systemctl restart proidentity
  is "installer: the server runs after a restart" answers

  offer 0.7.90
  load_scripts_from 0.7.90
  refused "installer without a version, a newer one is installed" 1 "0.7.91 is installed.*older version 0.7.90" sh "$scripts/install-release.sh" "$repo"
  run sh "$scripts/install-release.sh" "$repo" 0.7.90
  if [ "$code" = 0 ] && says "Installing version 0.7.90 of 20.*Version 0.7.91 was installed. The database doesn't go back"; then pass "installer with an older version: goes on and warns"
  else fail "installer with an older version: goes on and warns" "exit code $code"; fi
  is "installer: a package without agents leaves them" [ "$(ls "$opt/agents")" = agent-0.7.91.txt ]
  github
}

# The installer puts a version in place like the updater: beside the old one, then only
# names change.
part_installer_broken_off() {
  offer 0.7.91
  local_base
  load_scripts_from 0.7.91
  set -- sh "$scripts/install-release.sh" "$repo" 0.7.91
  installed() { [ "$code" = 0 ] && nothing_left && [ "$(cat "$opt/VERSION")" = 0.7.91 ] && systemctl restart proidentity && version_runs 0.7.91; }
  mkdir -p "$work/hangup" "$work/ctrl-c"
  printf '#!/bin/sh\nkill -HUP "$PPID"\nexec %s "$@"\n' "$(command -v mv)" > "$work/hangup/mv"
  printf '#!/bin/sh\nkill -INT "$PPID"\nexec %s "$@"\n' "$(command -v cp)" > "$work/ctrl-c/cp"
  chmod 755 "$work/hangup/mv" "$work/ctrl-c/cp"

  server new
  refused "installer, Ctrl+C while it copies" 1 "broken off. Nothing was changed" env PATH="$work/ctrl-c:$PATH" "$@"
  run env PATH="$work/hangup:$PATH" "$@"
  is "installer, the connection is lost while it puts the files in place: it goes on" installed

  server new
  chattr +i "$opt/bin/proidentity"
  refused "installer, the program can't be replaced" 1 "Operation not permitted.*Nothing was changed" "$@"
  chattr -i "$opt/bin/proidentity"
  chattr +i /etc/systemd/system/proidentity.service
  run "$@"
  chattr -i /etc/systemd/system/proidentity.service
  is "installer, a later step fails: the way on is named" eval '[ "$code" = 1 ] && says "broken off halfway. Run this script again to finish it" && nothing_left && answers'
  run "$@"
  is "installer, and the next run finishes it" installed

  # A first installation without room for config.yaml, then for it but not for the secrets.
  no_server
  mkdir "$etc"
  mount -t tmpfs -o size=4k tmpfs "$etc"
  head -c 4096 /dev/zero > "$etc/filler"
  for left in filler config.yaml; do
    run "$@"
    is "installer, no space for the settings, only $left is there: no half file" eval '[ "$code" = 1 ] && says "No space left on device.*Run this script again to finish it" && [ "$(ls "$etc")" = $left ]'
    rm -f "$etc/filler"
  done
  mount -o remount,size=1M "$etc"
  run "$@"
  database
  is "installer, and with more space the next run finishes it" installed
  systemctl stop proidentity
  umount "$etc"
  github
}

# Without a web proxy a new server has HTTPS of its own at port 443. Here the stand-in for GitHub has that port until it is stopped.
part_own_https() {
  no_server
  offer 0.7.91
  local_base
  load_scripts_from 0.7.91
  set -- sh "$scripts/install-release.sh" "$repo" 0.7.91
  run "$@"
  is "own HTTPS: not where another program has port 443" eval '[ "$code" = 0 ] && grep -qx PROIDENTITY_HTTPS_PORT=0 "$etc/proidentity.env" && ! says "in a browser" && [ ! -e "$etc/https.pem" ]'
  no_server
  { kill "$standin"; wait "$standin"; } 2>/dev/null
  run "$@"
  own="$("$opt/bin/proidentity" https-code)"
  is "own HTTPS: the installer names address and code" eval '[ "$code" = 0 ] && says "https://$(ip -o route get 192.0.2.1 | sed "s/.* src \([^ ]*\).*/\1/") .*$own"'
  database
  systemctl start proidentity
  sum() { openssl x509 -noout -fingerprint -sha256; }
  is "own HTTPS: the server answers there with this certificate" eval 'answers && [ "$(openssl s_client -connect 127.0.0.1:443 </dev/null 2>/dev/null | sum)" = "$(sum < "$etc/https.pem")" ] && curl -fsSk -o /dev/null https://127.0.0.1/api/v1/info'
  line="$(tr -d '\r' < "$docs/reverse-proxy.md" | grep '^openssl s_client')"
  is "own HTTPS: the guide's line for the code of any certificate at port 443" eval '[ -n "$line" ] && [ "$(bash -c "$line")" = "$own" ]'
  run "$opt/bin/proidentity" https-code
  is "own HTTPS: the code, and nothing else" [ "$said" = "$own" ]
  sed -i 's/^PROIDENTITY_HTTPS_PORT=.*/PROIDENTITY_HTTPS_PORT=0/' "$etc/proidentity.env"
  run proidentity restart
  is "own HTTPS: a 0 in the settings and \"proidentity restart\" switch it off" eval '[ "$code" = 0 ] && answers && says "Let your web proxy forward to it" && ! curl -sk -o /dev/null https://127.0.0.1/'
  run "$opt/bin/proidentity" https-code
  is "own HTTPS: with a proxy, how one gets the code that the app shows" eval '[ "$code" = 0 ] && says "$own .*the app shows the code of that one" && printf "%s\n" "$said" | grep -qF "$line"'
  run "$@"
  systemctl restart proidentity
  is "own HTTPS: a server that is there keeps its settings" eval 'answers && ! says "in a browser" && ! curl -sk -o /dev/null https://127.0.0.1/'
  start_standin
  github
}

# Somebody sits there and presses Enter once: then the server runs, also where there is no MariaDB yet. Whoever says n, names a
# database or already has one with something in it gets the lines, as every script does.
part_set_up() {
  offer 0.7.91
  local_base
  load_scripts_from 0.7.91
  bare="env -u PROIDENTITY_DATABASE_USER -u PROIDENTITY_DATABASE_PASS"
  install="$bare sh $scripts/install-release.sh $repo 0.7.91"
  set -- script -qec "$install" /dev/null
  by_hand() { [ "$code" = 0 ] && says "CREATE USER IF NOT EXISTS" && says "Initial admin password" && says "Before starting the service" && [ "$(systemctl is-active proidentity)" != active ]; }

  no_server
  typed="n
"
  run "$@"
  is "set up: n gives the lines, and nothing is made or started" eval 'says "Set up the rest now" && by_hand && [ -z "$(mariadb -N -e "SHOW DATABASES LIKE \"proidentity\"")" ]'
  typed="
"
  run "$@"
  is "set up: a server that is there isn't asked again" eval '[ "$code" = 0 ] && ! says "Set up the rest"'
  no_server
  run script -qec "sh $scripts/install-release.sh $repo 0.7.91" /dev/null
  is "set up: whoever names a database isn't asked" eval 'by_hand && ! says "Set up the rest"'
  no_server
  run $install
  is "set up: a script isn't asked" eval 'by_hand && ! says "Set up the rest"'

  no_server
  run "$@"
  password="$(printf '%s' "$said" | tr -d '\r' | sed -n 's/^Sign in as admin.*: //p')"
  is "set up: Enter, and the server runs and takes the password" eval '[ "$code" = 0 ] && says "The server runs" && ! says "CREATE USER|Before starting|the old version" && signs_in "$password"'
  systemctl stop proidentity
  rm -rf "$opt" "$etc"
  tables() { mariadb -N -e "SELECT table_name, create_time FROM information_schema.tables WHERE table_schema = 'proidentity'"; }
  first_tables="$(tables)"
  run "$@"
  is "set up: a database with something in it stays as it is" eval 'says "with something in it" && by_hand && [ -n "$first_tables" ] && [ "$(tables)" = "$first_tables" ]'

  no_server
  systemctl stop mariadb
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq 'mariadb-*' >/dev/null 2>&1 || exit 1
  rm -rf /var/lib/mysql
  run "$@"
  is "set up: without MariaDB it brings that, too" eval '[ "$code" = 0 ] && says "installs mariadb-server" && says "The server runs" && answers'
  typed=""
  github
}

# signs_in PASSWORD: the server runs and takes it.
signs_in() { curl -fsS -o /dev/null -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$1\"}" http://127.0.0.1:8080/api/v1/auth/login; }

# commands are those that somebody copies out of the README, one in each line.
commands() { tr -d '\r' < "$readme" | sed 's/\\|/|/g' | grep -oE '`(curl|sudo) [^`]*`|^(curl|sudo) .*' | tr -d '`' | sort -u; }

# from_readme END: the command that ends with these words.
from_readme() {
  commands | grep -E -- "$1\$" | grep . || { echo "the README has no command $1" >&2; exit 1; }
}

# Each command of the README, without Docker. Somebody at a terminal is asked once, a script never.
part_words() {
  is "README: no command that isn't tried here or in everything.sh" [ "$(commands | sed 's/.*install.sh | //' | sort)" = "$(printf '%s\n' \
    "sudo proidentity backup" "sudo proidentity restore FILE" "sudo proidentity status" "sudo proidentity update" \
    "sudo sh" "sudo sh -s docker" "sudo sh -s native" "sudo sh -s update" | sort)" ]
  asks="$(from_readme '\| sudo sh')"
  offer 0.7.90
  no_server
  run setsid -w bash -c "$asks"
  is "no word and no terminal: it says which words there are, and does nothing" eval '[ "$code" = 1 ] && says "native \| docker \| scanner" && [ ! -e "$opt" ]'
  at_terminal() { run python3 "$tools/answer.py" "$1" "$2" "$asks"; } # QUESTION ANSWER
  at_terminal "Enter for 1:" 3
  is "3: where the line for the scanner is" eval '[ "$code" = 0 ] && says "What do you want on this machine" && says "Add a device, Scanner" && [ ! -e "$opt" ]'
  at_terminal "Enter for 1:" 4
  is "another answer: nothing" eval '[ "$code" = 1 ] && says "isn.t one of them" && [ ! -e "$opt" ]'
  at_terminal "Enter for 1:" ""
  password="$(printf '%s' "$said" | tr -d '\r' | sed -n 's/^Sign in as admin.*: //p')"
  is "Enter: the server runs and takes the password, after one question" eval '[ "$code" = 0 ] && says "The server runs" && ! says "Set up the rest|CREATE USER" && signs_in "$password"'
  offer 0.7.91
  updated "Enter on a machine with a server: it is updated" 0.7.91 "is on this machine already. Update it now.*The signature is good" python3 "$tools/answer.py" "[Y/n]" "" "$asks"

  offer 0.7.90
  no_server
  run bash -c "$(from_readme 'sh -s native')"
  password="$(printf '%s' "$said" | sed -n 's/^Sign in as admin.*: //p')"
  is "native: without a question to the running server" eval '[ "$code" = 0 ] && says "The server runs" && ! says "[?]" && signs_in "$password"'
  run bash -c "$(from_readme 'proidentity status')"
  is "status" eval '[ "$code" = 0 ] && says "ProIdentity Access 0.7.90, directly on this machine: active"'
  offer 0.7.91
  updated "update" 0.7.91 "The signature is good" bash -c "$(from_readme 'proidentity update')"
  run bash -c "$(from_readme 'sh -s native')"
  is "native once more: an update, and nothing is made anew" eval '[ "$code" = 0 ] && says "Already up to date" && signs_in "$password"'

  server old
  run bash -c "$(from_readme 'sh -s update' | sed 's/update$/backup/')"
  is "a server of $old_version can be backed up before its update" eval '[ "$code" = 0 ] && says "Backup: /var/backups/proidentity/"'
  # Only what stands in the signed package is started, not a script that lies beside it.
  update="$(from_readme 'sh -s update')"
  rm -f "$work/trace"
  for script in install-release.sh update-release.sh; do printf '#!/bin/sh\ntouch %s\n' "$work/trace" > "$base/v0.7.91/$script"; done
  printf 'x' | dd of="$base/v0.7.91/$(name_of 0.7.91).tar.gz" bs=1 seek=1000000 conv=notrunc 2>/dev/null
  refused "update of $old_version: a changed package" 1 "the signature is for another package" bash -c "$update"
  cp "$releases/v0.7.91/$(name_of 0.7.91).tar.gz" "$base/v0.7.91/"
  updated "update of $old_version" 0.7.91 "The signature is good" bash -c "$update"
  is "and no script was started that lies beside the package" [ ! -e "$work/trace" ]
  run proidentity status
  is "and from then on it has the command" eval '[ "$code" = 0 ] && says "0.7.91, directly"'

  # A machine that can't do it hears that at once.
  no_server
  native="$(from_readme 'sh -s native' | sed 's/sudo //')"
  sed 's/^\(MemTotal: *\)[0-9]*/\1500000/; s/^\(SwapTotal: *\)[0-9]*/\10/' /proc/meminfo > "$work/meminfo"
  mount --bind "$work/meminfo" /proc/meminfo
  run bash -c "$native"
  umount /proc/meminfo
  is "too little memory" eval '[ "$code" = 1 ] && says "has 488 MB of memory, and this needs 900 MB. Nothing was changed" && [ ! -e "$opt" ]'
  mkdir -p "$work/arm"
  printf '#!/bin/sh\necho aarch64\n' > "$work/arm/uname"
  chmod 755 "$work/arm/uname"
  run env PATH="$work/arm:$PATH" bash -c "$native"
  is "ARM" eval '[ "$code" = 1 ] && says "no server for this processor .aarch64. yet" && [ ! -e "$opt" ]'
}

# What a second pair of eyes finds in the scripts, for example a name that two functions use.
part_shellcheck() {
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq shellcheck >/dev/null 2>&1
  rm -rf "$work/package"
  mkdir "$work/package"
  tar -xzf "$releases/v0.7.91/$(name_of 0.7.91).tar.gz" -C "$work/package"
  run shellcheck -s dash -S warning -e SC1007,SC2154 "$work/package/install-release.sh" "$work/package/update-release.sh" "$work"/package/docker/*.sh
  is "the scripts pass shellcheck" [ "$code" = 0 ]
}

# A backup, and on another machine the restore. What this server keeps beside its database comes along, and the storage key stays out,
# also while it is being changed.
part_backup() {
  server new
  beside=/var/lib/proidentity
  backups=/var/backups/proidentity
  rm -rf "$backups" /root/b
  mkdir -p "$beside" /root/b
  echo kept > "$beside/state"
  mariadb proidentity -e "CREATE TABLE kept_here (x INT)"
  cp "$etc/storage.key" /root/b/storage.key
  cp "$etc/storage.key" "$etc/storage.key.new"
  backup="$(from_readme 'proidentity backup')"
  run bash -c "$backup"
  made="$(ls "$backups"/*.tar.gz)"
  names="$(tar -tzf "$made")"
  is "backup: one file with all but the storage key" eval '[ "$code" = 0 ] && says "Backup: $made" && says "in another place.* $etc/storage.key" && [ "$(stat -c %a "$made" "$backups" | tr "\n" " ")" = "600 700 " ] && [ "$(ls -A "$backups" | wc -l)" = 1 ] &&
    [ "$(printf "%s\n" "$names" | grep -cx -e proidentity.sql -e etc/proidentity/config.yaml -e etc/proidentity/proidentity.env -e var/lib/proidentity/state)" = 4 ] && ! printf "%s" "$names" | grep -q "storage.key"'
  secrets() { sed -nE 's/^(PROIDENTITY_JWT_SECRET|PROIDENTITY_DATABASE_DSN|WG_ADMIN_PASS|MYSQL_[A-Z_]*PASSWORD)=//p' "$1" | grep .; }
  secrets "$etc/proidentity.env" > "$work/secrets"
  is "backup: no secret of this machine is in it" eval '[ "$(wc -l < "$work/secrets")" = 3 ] && ! tar -xzOf "$made" | grep -aFf "$work/secrets" && tar -xzOf "$made" etc/proidentity/proidentity.env | grep -qx WG_ADMIN_PASS='
  sleep 1 # or the first one is the one from above
  touch "$backups/proidentity-$(date +%Y%m%d-%H%M%S).tar.gz" "$backups/proidentity-$(date -d '1 second' +%Y%m%d-%H%M%S).tar.gz"
  run bash -c "$backup"
  is "backup: none is ever replaced by another one of the same second" eval '[ "$code" = 0 ] && [ "$(find "$backups" -name "*.gz" -empty | wc -l)" = 2 ] && [ "$(ls "$backups" | wc -l)" = 4 ]'
  find "$backups" -type f ! -samefile "$made" -delete
  # A disk of somebody else sees nothing but the finished file, also if the backup breaks off.
  mkdir -p "$work/disk-of-others" "$work/interrupt"
  (while :; do ls -A "$work/disk-of-others"; done) > "$work/seen" 2>/dev/null &
  watcher=$!
  run proidentity backup "$work/disk-of-others"
  is "backup: in the folder lies only the finished file" eval '[ "$code" = 0 ] && ! grep -Evq "^(proidentity-[0-9-]*\.tar\.gz|\.proidentity\.[A-Za-z0-9]{6})$" "$work/seen" && [ "$(ls "$work/disk-of-others" | wc -l)" = 1 ]'
  rm "$work"/disk-of-others/*
  : > "$work/seen"
  printf '#!/bin/sh\nkill -INT "$PPID"\nexec %s "$@"\n' "$(command -v tar)" > "$work/interrupt/tar"
  chmod 755 "$work/interrupt/tar"
  run env PATH="$work/interrupt:$PATH" proidentity backup "$work/disk-of-others"
  kill "$watcher"
  is "backup: broken off, nothing of it is left" eval '[ "$code" = 1 ] && [ ! -s "$work/seen" ] && [ -z "$(ls -A "$work/disk-of-others")" ] && [ -z "$(ls -d /var/tmp/proidentity.* 2>/dev/null)" ]'
  rmdir "$work/disk-of-others"
  # In a folder like /tmp somebody else has put links where the backup could go.
  mkdir -m 1777 "$work/open"
  echo mine > "$work/victim"
  for ahead in $(seq 0 20); do
    guess="$work/open/proidentity-$(date -d "$ahead seconds" +%Y%m%d-%H%M%S).tar.gz"
    ln -s "$work/victim" "$guess"
    ln -s "$work/victim" "$guess.part"
  done
  run proidentity backup "$work/open"
  is "backup: a link that waits for it isn't followed" eval '[ "$code" = 0 ] && [ "$(cat "$work/victim")" = mine ] && [ "$(find "$work/open" -type f | wc -l)" = 1 ]'
  chmod 0777 "$work/open"
  refused "backup: not into a folder that others can change" 1 "others than root can change the folder" proidentity backup "$work/open/deeper"
  rm -rf "$work/open"
  # Links and other names of the key, and a file from elsewhere.
  ln -s "$etc/storage.key" "$etc/another-name"
  ln -s /etc/shadow "$etc/foreign"
  ln -s config.yaml "$etc/within"
  ln "$etc/storage.key" "$beside/hard"
  run proidentity backup "$work/links"
  names="$(tar -tzf "$work"/links/*.tar.gz)"
  is "backup: no link leads the key or a foreign file into it" eval '[ "$code" = 0 ] && says "because it is a link to another place: $etc/foreign" && ! printf "%s" "$names" | grep -Eq "another-name|foreign|hard" && printf "%s\n" "$names" | grep -qx etc/proidentity/within &&
    ! tar -xzOf "$work"/links/*.tar.gz | grep -aFf <(cut -d " " -f 3 "$etc/storage.key" | grep -E ".{40}")'
  rm -rf "$work/links" "$etc/another-name" "$etc/foreign" "$etc/within" "$beside/hard"
  systemctl stop mariadb
  run bash -c "$backup"
  is "backup: without the database there is none" eval '[ "$code" = 1 ] && says "there is no backup" && [ "$(ls -A "$backups" | wc -l)" = 1 ]'
  systemctl start mariadb
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq gnupg >/dev/null 2>&1
  export GNUPGHOME="$work/gpg"
  mkdir -p -m 700 "$GNUPGHOME"
  gpg --batch --quiet --passphrase '' --quick-generate-key backup@example.com 2>/dev/null
  gpg --batch --armor --export > "$work/backup-public.asc"
  run env PROIDENTITY_BACKUP_GPG_KEY="$work/backup-public.asc" proidentity backup "$work/encrypted"
  is "backup: encrypted, and nothing readable beside it" eval '[ "$code" = 0 ] && [ "$(ls -A "$work/encrypted")" = "$(basename "$(ls "$work"/encrypted/*.tar.gz.gpg)")" ] && gpg --batch --quiet --decrypt "$work"/encrypted/*.gpg | tar -tz | grep -qx proidentity.sql'
  rm -rf "$work/encrypted" "$GNUPGHOME"
  unset GNUPGHOME

  mv "$made" /root/b/
  made="/root/b/$(basename "$made")"
  restore="$(from_readme 'proidentity restore FILE' | sed "s|FILE|$made|")"
  no_server
  rm -rf "$beside" "$backups"
  offer 0.7.90
  bash -c "$(from_readme 'sh -s native')" >/dev/null 2>&1
  tables() { mariadb -N proidentity -e "SHOW TABLES" | sort | tr '\n' ' '; }
  first_tables="$(tables)"
  mkdir -p "$beside"
  touch "$beside/off"
  mv /root/b/storage.key "$work/usb.key"
  head -c 48 /dev/urandom | base64 > /root/b/storage.key
  # Everything that can be wrong is noticed while the server that is here still runs, and none of its files has changed.
  files() { find "$beside" "$etc" -type f -exec sha256sum {} + | sort; }
  here_before="$(files)$first_tables"
  still() { is "$1: files and database of this server are as before" eval '[ "$(files)$(tables)" = "$here_before" ] && [ -z "$(ls -d "$beside"/.restore.* "$etc.before-restore" 2>/dev/null)" ]'; }
  refused "restore: a wrong storage key" 1 "belongs to another backup" bash -c "$restore"
  cp "$work/usb.key" /root/b/storage.key
  bad=/root/b/bad.tar.gz
  pack() { tar -czf "$bad" -C "$work/r" $(ls "$work/r"); }
  repack() { rm -rf "$work/r" && mkdir "$work/r" && tar -xzf "$made" -C "$work/r" && sed -i "$1" "$work/r/proidentity.sql" && pack; }
  head -c "$(($(stat -c %s "$made") / 2))" "$made" > "$bad"
  refused "restore: half a file" 1 "can't be read as a backup, or a part of it is missing" proidentity restore "$bad"
  repack '/^-- Dump completed/d'
  refused "restore: a database that broke off" 1 "isn't complete" proidentity restore "$bad"
  repack 's/^USE `proidentity`/USE `other`/'
  refused "restore: a database of another name" 1 "has another name" proidentity restore "$bad"
  # Somebody has changed it where it was kept, to become root here.
  repack ''
  cp /bin/sh "$work/r/var/lib/proidentity/shell"
  chmod 4755 "$work/r/var/lib/proidentity/shell"
  pack
  refused "restore: a program with the rights of root in it" 1 "somebody has changed it" proidentity restore "$bad"
  rm "$work/r/var/lib/proidentity/shell"
  mknod -m 666 "$work/r/var/lib/proidentity/disk" b 8 0
  pack
  refused "restore: a disk in it that everybody can open" 1 "somebody has changed it" proidentity restore "$bad"
  mkdir -p "$work/old-client"
  printf '#!/bin/sh\ncase " $* " in *" --sandbox "*) exit 7 ;; esac\nexec %s "$@"\n' "$(command -v mariadb)" > "$work/old-client/mariadb"
  chmod 755 "$work/old-client/mariadb"
  refused "restore: a MariaDB client that can't keep commands back" 1 "Update the package mariadb-client" env PATH="$work/old-client:$PATH" proidentity restore "$made"
  mv "$beside" "$beside.kept" && mkdir "$beside" && mount -t tmpfs -o size=100m tmpfs "$beside" && touch "$beside/off"
  refused "restore: no room" 1 "isn't enough free space" bash -c "$restore"
  umount "$beside" && rmdir "$beside" && mv "$beside.kept" "$beside"
  still "restore, refused"
  # What nobody can see before: the old data is there again.
  repack '/sandbox mode/d; s/^-- Dump completed/\\! touch \/root\/by-sql\n&/'
  run proidentity restore "$bad"
  is "restore: a command in the database isn't run, and the server from before runs again" eval '[ "$code" = 1 ] && [ ! -e /root/by-sql ] && says "The server runs as before, with its own data" && answers'
  rm -rf "$etc/keys-before" /root/by-sql
  still "restore, with a command in the database"
  repack 's/^-- Dump completed/THIS IS NO SQL;\n&/'
  run proidentity restore "$bad"
  is "restore: the database can't be read: the server from before runs again" eval '[ "$code" = 1 ] && says "What was here before comes back.*The server runs as before, with its own data" && answers'
  rm -rf "$etc/keys-before"
  still "restore, broken off"
  repack "s/'storage_key_check'/'nobody_knows'/"
  head -c 32 /dev/urandom | base64 | sed 's/^/x /' > /root/b/storage.key
  run proidentity restore "$bad"
  is "restore: the new server doesn't start: the one from before runs again" eval '[ "$code" = 1 ] && says "The server runs as before, with its own data" && answers'
  rm -rf "$etc/keys-before"
  still "restore, server didn't start"
  cp "$work/usb.key" /root/b/storage.key
  # The power goes while the database is being put back. The first run ends there, and the same command puts everything right.
  mkdir -p "$work/power"
  printf '#!/bin/sh\ncase " $* " in *" --help "*) exit 0 ;; esac\nkill -9 "$PPID"\n' > "$work/power/mariadb"
  chmod 755 "$work/power/mariadb"
  run env PATH="$work/power:$PATH" proidentity restore "$made"
  is "restore: broken off like without power, the old data lies aside" eval '[ "$code" != 0 ] && [ -e "$beside/.restore.before/moved" ] && [ -f "$beside/.restore.before/files/off" ]'
  rm -rf "$backups"
  old_secret="$(sed -n 's/^PROIDENTITY_JWT_SECRET=//p' "$etc/proidentity.env")"
  run bash -c "$restore"
  is "restore: the next run first puts back what was there" says "An earlier restore broke off halfway"
  saved="$(ls "$backups"/*.tar.gz)"
  is "restore: nobody who was signed in still is, also on the same machine" eval '[ -n "$old_secret" ] && ! grep -qF "$old_secret" "$etc/proidentity.env" && [ "$(grep -c "^PROIDENTITY_JWT_SECRET=.\{64\}$" "$etc/proidentity.env")" = 1 ]'
  is "restore: nothing is left aside" eval '[ -z "$(ls -d "$beside"/.restore.* "$etc.before-restore" 2>/dev/null)" ]'
  is "restore: on a new machine all of it is there again, with the password of its own database" eval '[ "$code" = 0 ] && says "Restored. The server runs" && answers && cmp -s "$etc/storage.key" "$work/usb.key" &&
    [ "$(ls "$beside")" = state ] && [ "$(cat "$beside/state")" = kept ] && mariadb proidentity -e "SELECT * FROM kept_here" && "$opt/bin/proidentity" storage-key check >/dev/null'
  cp "$etc"/keys-before/* "$(dirname "$saved")/keys" 2>/dev/null
  cp "$(ls -t "$etc"/keys-before/* | tail -n 1)" "$(dirname "$saved")/storage.key"
  run proidentity restore "$saved"
  is "restore: and what was here before can be put back" eval '[ "$code" = 0 ] && [ "$(tables)" = "$first_tables" ]'
  rm -rf "$work/newer"
  mkdir "$work/newer"
  echo 9.9.9 > "$work/newer/version"
  tar -xzOf "$made" proidentity.sql > "$work/newer/proidentity.sql"
  tar -czf "$work/newer/b.tar.gz" -C "$work/newer" version proidentity.sql
  refused "restore: not from a newer version" 1 "is from version 9.9.9, and version 0.7.90 is installed" proidentity restore "$work/newer/b.tar.gz"
  refused "restore: not from something else" 1 "isn't a backup of this program" proidentity restore "$(ls "$old"/*.tar.gz)"
  # The database on another machine, which has to prove who it is.
  cat "$work/crt" "$work/key" > /etc/mysql/standin.pem
  chown mysql /etc/mysql/standin.pem
  printf '[mysqld]\nssl-cert=/etc/mysql/standin.pem\nssl-key=/etc/mysql/standin.pem\nbind-address=0.0.0.0\n' > /etc/mysql/mariadb.conf.d/99-standin.cnf
  cp /etc/hosts "$work/hosts"
  sed "s/^127.0.0.1 github.com api.github.com/$(hostname -I | cut -d ' ' -f 1) api.github.com\n127.0.0.1 github.com/" "$work/hosts" > /etc/hosts
  systemctl restart mariadb
  password="$(sed -n 's/^PROIDENTITY_DATABASE_DSN=[^:]*:\(.*\)@tcp.*/\1/p' "$etc/proidentity.env")"
  user="$(sed -n 's/^PROIDENTITY_DATABASE_DSN=\([^:]*\):.*/\1/p' "$etc/proidentity.env")"
  mariadb -e "CREATE USER '$user'@'%' IDENTIFIED BY '$password'; GRANT ALL PRIVILEGES ON proidentity.* TO '$user'@'%'"
  sed -i 's/@tcp([^)]*)\/proidentity.*/@tcp(api.github.com:3306)\/proidentity?tls=true/' "$etc/proidentity.env"
  run proidentity restart
  run proidentity restore "$made"
  is "restore: with the database on another machine, checked by its certificate" eval '[ "$code" = 0 ] && says "Restored. The server runs" && ! says "doesn.t check who" && answers && mariadb proidentity -e "SELECT * FROM kept_here"'
  repack 's/^-- Dump completed/THIS IS NO SQL;\n&/'
  run proidentity restore "$bad"
  is "restore: and there the server from before comes back, too" eval '[ "$code" = 1 ] && says "The server runs as before, with its own data" && answers && mariadb proidentity -e "SELECT * FROM kept_here"'
  cp "$work/hosts" /etc/hosts
  rm /etc/mysql/mariadb.conf.d/99-standin.cnf
  systemctl restart mariadb
  rm -rf "$beside" "$backups" /root/b
}

load_scripts_from() {
  scripts="$(mktemp -d /root/scripts.XXXXXX)"
  cp "$releases/v$1/install-release.sh" "$releases/v$1/update-release.sh" "$scripts/"
}

part_updater_with_program() {
  server new
  local_base
  set -- "$opt/update-release.sh"
  refusals "update" "damaged or was changed" "package is for another system" "isn't a proidentity-server-release-v1" "is version 0.7.90, not 0.7.91" "key that this server doesn't know.*sudo $opt/update-release.sh --recover" "$@"
  is "update: an unknown list of keys isn't kept" [ ! -e "$opt/release-keys.txt" ]
  # OpenSSL would take this one: the program's answer counts.
  offer 0.7.91 withdrawn
  refused "update: withdrawn key" 1 "signed with a key that was withdrawn" "$@"
  is "update: the list of keys is kept" grep -q '^keys-text ' "$opt/release-keys.txt"
  offer 0.7.91
  refused "update: the withdrawn key, now without the list" 1 "signed with a key that was withdrawn" "$@"
  rm "$opt/release-keys.txt"
  offer 0.7.91
  rm -rf "$base/v0.7.91"
  refused "update: there is no such version" 1 "there is no version 0.7.91" "$@"

  offer "$old_version"
  refused "\"latest\" is a very old release" 0 "Already up to date" "$@"
  refused "\"latest\" is a very old release, with force" 0 "Already up to date" env PROIDENTITY_FORCE_UPDATE=1 "$@"
  offer 0.7.90
  refused "update: nothing newer, older than 60 days" 0 "Already up to date. This release is from 20.*Compare with the version on https://access.proidentity.cloud" "$@"

  offer 0.7.91
  chmod 750 "$etc"
  mkdir "$opt/agents"
  touch "$opt/agents/stale"
  # No OpenSSL is needed, and none that says yes to everything is asked.
  updated "update 0.7.90 to 0.7.91, without OpenSSL" 0.7.91 "The signature is good: version 0.7.91 of 20" env PATH="$work/openssl1:$PATH" "$@"
  is "update: an existing settings folder keeps its rights" [ "$(stat -c %a "$etc")" = 750 ]
  is "update: the agents are the ones of the package" [ "$(ls "$opt/agents")" = agent-0.7.91.txt ]
  is "update: the backup has the old agents" [ -e "$(ls -d "$opt"/backups/pre-update-* | tail -n 1)/agents/stale" ]
  refused "update: nothing newer" 0 "Already up to date\\. *$" "$@"
  updated "update: the same version again" 0.7.91 "Updated ProIdentity Access server to 0.7.91" env PROIDENTITY_FORCE_UPDATE=1 "$@"

  offer 0.7.90
  refused "\"latest\" is an old release" 0 "Already up to date" "$@"
  refused "\"latest\" is an old release, with force" 0 "Already up to date" env PROIDENTITY_FORCE_UPDATE=1 "$@"
  offer 0.7.92 next
  updated "after a lost YubiKey" 0.7.92 "The signature is good" "$@"
  # The release key is the known one, only the list is by a CA that this server doesn't know.
  server new
  offer 0.7.91 new-ca
  updated "after a lost CA" 0.7.91 "The signature is good" "$@"
  is "after a lost CA: the list of an unknown CA isn't kept" [ ! -e "$opt/release-keys.txt" ]
  github

  # An error of GitHub doesn't mean that the file is missing.
  server new
  offer 0.7.91
  for file in release.sig tar.gz; do
    echo "$file" > "$work/fault"
    refused "update: GitHub answers 503 for $file" 1 "$file can't be downloaded. Nothing was changed" "$@"
  done
  rm "$work/fault"
}

part_updater_with_openssl() {
  server old
  offer 0.7.91
  load_scripts
  local_base
  set -- sh "$scripts/update-release.sh"
  refusals "update of $old_version" "the signature is for another package" "system:11:linux-arm64" "proidentity-app-release-v1" "version:6:0.7.90" "key that this script doesn't know" "$@"
  offer 0.7.91
  rm -rf "$base/v0.7.91"
  refused "update of $old_version: the version isn't public yet" 1 "Version 0.7.91 isn't public yet" "$@"
  offer 0.7.91
  # The installed copy would check no signature, so it isn't named.
  mkdir -p "$work/open"
  chmod 1777 "$work/open"
  cp "$scripts"/*.sh "$work/open/"
  refused "update of $old_version from an open folder" 1 "only root can change.*Use these commands" sh "$work/open/update-release.sh"
  typed="$new_code
"
  refused "update of $old_version: --recover needs a newer program" 1 "Only versions from 0.7.40 on can" "$@" --recover
  is "update of $old_version: --recover asks for no code then" eval '! says "Type the code"'
  typed=""

  # Programs before 0.7.40 take this word for a settings file. This one would make
  # them fill the database "planted".
  mariadb -e "DROP DATABASE IF EXISTS planted; CREATE DATABASE planted; GRANT ALL ON planted.* TO 'proidentity'@'localhost'"
  planted="$(mktemp -d /tmp/planted.XXXXXX)"
  cat > "$planted/release-check" <<'END'
server:
  host: "127.0.0.1"
  port: 8099
database:
  dsn: "proidentity:testpw@tcp(127.0.0.1:3306)/planted"
auth:
  jwt_secret: "a-secret-that-is-long-enough-for-the-old-program"
END
  chmod 777 "$planted"
  cd "$planted" || exit 1
  not_planted() { [ -z "$(mariadb -N -e "SHOW TABLES IN planted")" ]; }
  mkdir -p "$work/fetched"
  run sh "$scripts/install-release.sh" --fetch "$work/fetched" "$repo" 0.7.91
  rm -rf "$work/fetched"
  is "installer: a file release-check in the current folder isn't used" not_planted
  typed="$new_code
"
  run "$@" --recover
  typed=""
  is "--recover: a file release-check in the current folder isn't used" not_planted
  updated "update of $old_version with the loaded scripts" 0.7.91 "The signature is good" "$@"
  cd / || exit 1
  is "a file release-check in the current folder isn't used" not_planted
  github
}

part_old_updater() {
  server old
  offer 0.7.91
  updated "update of $old_version with its own updater" 0.7.91 "Updated ProIdentity Access server to 0.7.91" "$opt/update-release.sh"
  run proidentity status
  is "and it has the command proidentity" eval '[ "$code" = 0 ] && says "0.7.91, directly on this machine: active"'
  is "the new scripts are there" cmp -s "$opt/update-release.sh" "$releases/v0.7.91/update-release.sh"
  offer 0.7.92 both-new
  refused "from then on, signatures count" 3 "key that this server doesn't know" "$opt/update-release.sh"
  offer 0.7.92 next
  updated "and the next update works" 0.7.92 "The signature is good" "$opt/update-release.sh"
}

part_ways_to_start() {
  local_base
  for how in 'cd /opt/proidentity && ./update-release.sh' 'cd /opt/proidentity && sh update-release.sh' 'cd /tmp && /opt/proidentity/update-release.sh' 'cd /opt && sh proidentity/update-release.sh'; do
    server new
    offer 0.7.91
    updated "started as: $how" 0.7.91 "The signature is good" bash -c "$how"
  done
  github
}

part_folders() {
  server new
  offer 0.7.91
  local_base
  trace="$work/trace"
  rm -f "$trace"
  folder() { # KIND: a folder with the updater and a false installer
    rm -rf "$work/folder"
    install -d -m 0755 "$work/folder"
    cp "$opt/update-release.sh" "$work/folder/"
    printf '#!/bin/sh\ntouch %s\nexit 1\n' "$trace" > "$work/folder/install-release.sh"
    chmod 755 "$work/folder/install-release.sh"
  }
  for kind in like-tmp group-writable other-owner folder-of-another link missing; do
    folder
    case "$kind" in
      like-tmp) chmod 1777 "$work/folder" ;;
      group-writable) chmod 775 "$work/folder/install-release.sh" ;;
      other-owner) chown nobody "$work/folder/install-release.sh" ;;
      folder-of-another) chown nobody "$work/folder" ;;
      link) mv "$work/folder/install-release.sh" "$work/false.sh"; ln -s "$work/false.sh" "$work/folder/install-release.sh" ;;
      missing) rm "$work/folder/install-release.sh" ;;
    esac
    refused "updater beside a false installer ($kind)" 1 "only root can change.*Use the installed copy: *sudo $opt/update-release.sh" sh "$work/folder/update-release.sh"
  done
  is "no false installer was started" [ ! -e "$trace" ]
  folder
  chmod 775 "$opt"
  refused "installed copy in an open folder" 1 "Use these commands:.*sudo mktemp -d.*releases/latest/download" "$opt/update-release.sh"
  refused "another copy, and the installed one in an open folder" 1 "Use these commands:" sh -c "chmod 1777 $work/folder; sh $work/folder/update-release.sh"
  chown nobody "$opt"
  load_scripts_from 0.7.91
  updated "the commands help" 0.7.91 "The signature is good" sh "$scripts/update-release.sh"
  is "and the folder is right again" [ "$(stat -c '%U %a' "$opt")" = "root 755" ]
  github
}

part_recover() {
  server new
  offer "$old_version"
  typed="$new_code
"
  refused "--recover never goes back" 1 "older than the installed version" "$opt/update-release.sh" --recover
  typed=""
  for way in both-new skipped; do
    server new
    offer 0.7.92 "$way"
    refused "$way: refused with the text" 3 "you have received a mail with a code.*https://access.proidentity.cloud.*--recover" "$opt/update-release.sh"
    typed=""
    refused "$way: without a code" 1 "The present key of ProIdentity is ZXEA-221C-Q16M-624E.*without the code" "$opt/update-release.sh" --recover
    typed="$wrong_code
"
    refused "$way: another code" 1 "isn't signed with the key that has this code" "$opt/update-release.sh" --recover
    typed="ZXEA-221C-Q16M-624E
"
    refused "$way: the code of the present key" 1 "isn't signed with the key that has this code" "$opt/update-release.sh" --recover
    typed="$new_code
"
    offer 0.7.92 unsigned-new
    refused "$way: unsigned, with the right code" 1 "signature is missing or wrong" "$opt/update-release.sh" --recover
    offer 0.7.92 "$way"
    sed -i "/^pub-/d" "$base/v0.7.92/$(name_of 0.7.92).release.sig"
    refused "$way: the file doesn't name its key" 1 "doesn't name the key" "$opt/update-release.sh" --recover
    offer 0.7.92 "$way"
    printf 'x' >> "$base/v0.7.92/$(name_of 0.7.92).tar.gz"
    refused "$way: changed package, with the right code" 1 "damaged or was changed" "$opt/update-release.sh" --recover

    offer 0.7.92 "$way"
    echo "a list of the keys that are replaced" > "$opt/release-keys.txt"
    rm -f "$work/log"
    updated "$way: --recover with the right code" 0.7.92 "Updated ProIdentity Access server to 0.7.92" "$opt/update-release.sh" --recover
    typed=""
    is "$way: no script was loaded" eval "[ -s $work/log ] && ! grep -q '\.sh' $work/log"
    is "$way: the old list of keys is in the backup" eval "[ ! -e $opt/release-keys.txt ] && [ -e $opt/backups/pre-update-*/release-keys.txt ]"
    is "$way: and its place for going back is named" says "Backup: $opt/backups/pre-update-[0-9]* To go back, also put release-keys.txt from there into $opt"
    offer 0.7.92
    updated "$way: from then on the new key is known" 0.7.92 "The signature is good" env PROIDENTITY_FORCE_UPDATE=1 "$opt/update-release.sh"
    typed="$new_code
"
    offer 0.7.90
    refused "$way: never back with --recover" 1 "older than the installed version" "$opt/update-release.sh" --recover
    typed=""
  done
  server new
  offer 0.7.91 withdrawn
  typed="ZXEA-221C-Q16M-624E
"
  refused "--recover with a withdrawn key" 1 "ERROR: the package isn't signed with the key|withdrawn" "$opt/update-release.sh" --recover
  typed=""
}

# What was started before a fault must not leave the server off, or half of a version.

not_off() { [ "$(systemctl is-active proidentity)" = active ] && [ "$(cat "$opt/VERSION")" = 0.7.90 ]; }
nothing_left() { [ -z "$(ls -d "$opt/.new" /etc/systemd/system/*.new /tmp/tmp.* /var/tmp/tmp.* 2>/dev/null)" ]; }
version_runs() {
  answers && [ "$(cat "$opt/VERSION")" = "$1" ] && [ "$(readlink "/proc/$(systemctl show proidentity -p MainPID --value)/exe")" = "$opt/bin/proidentity" ] &&
    [ "$("$opt/bin/proidentity" release-check --version | sed -n 's/^Version: //p')" = "$1" ]
}

while_stopping() {
  for _ in $(seq 1 300); do
    [ "$(systemctl is-active proidentity)" != deactivating ] || return 0
    sleep 0.1
  done
}

# cuts FILE COMMAND...: runs the command with every beginning of the file that the
# shell takes for a whole script.
cuts() {
  file="$1" cut="$work/cut/$(basename "$1")"
  shift
  count=0
  before="$(state)"
  for n in $(seq 0 $(($(wc -l < "$file") - 1))); do
    head -n "$n" "$file" > "$cut"
    sh -n "$cut" 2>/dev/null || continue
    count=$((count + 1))
    run "$@"
    not_off || { said="cut after line $n: $said"; return 1; }
  done
  cp "$file" "$cut"
  [ "$count" -gt 10 ] && [ "$(state)" = "$before" ]
}

part_loaded_halfway() {
  server new
  offer 0.7.91
  local_base
  install -d -m 0755 "$work/cut"
  cp "$opt"/*.sh "$work/cut/"
  is "the updater, cut after any line, does nothing" cuts "$opt/update-release.sh" sh "$work/cut/update-release.sh"
  is "with an installer that is cut after any line, the updater does nothing" cuts "$opt/install-release.sh" sh "$work/cut/update-release.sh"
  is "the installer, cut after any line, does nothing" cuts "$opt/install-release.sh" sh "$work/cut/install-release.sh" "$repo" 0.7.91
  : > "$work/cut/install-release.sh"
  refused "updater beside an empty installer" 1 "install-release.sh isn't complete.*Use the installed copy: *sudo $opt/update-release.sh" sh "$work/cut/update-release.sh"
  : > "$opt/install-release.sh"
  refused "installed updater beside an empty installer" 1 "install-release.sh isn't complete.*Use these commands:" "$opt/update-release.sh"
  github
}

part_full_disk() {
  local_base
  offer 0.7.91
  load_scripts_from 0.7.91
  server new
  size="$(du -sm "$opt" | cut -f 1)"
  # Not enough for the backup, and enough for it but not for the new version.
  for free in 5 $((size + 5)); do
    server new
    systemctl stop proidentity
    mv "$opt" "$work/opt"
    truncate -s 200M "$work/disk"
    mkfs.ext4 -q -F -m 0 "$work/disk"
    mkdir "$opt"
    mount -o loop "$work/disk" "$opt"
    cp -a "$work/opt/." "$opt/"
    rm -rf "$work/opt"
    # With this name for it, the old program gives no space back: as if the new one were
    # so much bigger.
    ln "$opt/bin/proidentity" "$opt/link"
    left="$(df -B1M --output=avail "$opt" | tail -n 1)"
    fallocate -l "$((left - free))M" "$opt/filler"
    systemctl start proidentity
    answers
    if [ "$free" = 5 ]; then
      refused "installer, a disk with $free MB left: nothing has changed" 1 "No space left on device.*Nothing was changed" sh "$scripts/install-release.sh" "$repo" 0.7.91
    fi
    refused "a disk with $free MB left: nothing has changed" 1 "No space left on device.*Nothing was changed" "$opt/update-release.sh"
    rm "$opt/filler" "$opt/link"
    updated "and with more space the update works" 0.7.91 "Updated ProIdentity Access server" "$opt/update-release.sh"
    systemctl stop proidentity
    umount "$opt"
  done

  server new
  mkdir -p "$work/small"
  mount -t tmpfs -o size=12M tmpfs "$work/small"
  refused "no space to unpack the package" 1 "the package can't be unpacked.*Is the disk full. Nothing was changed" env TMPDIR="$work/small" "$opt/update-release.sh"
  is "and nothing of it is left" [ -z "$(ls "$work/small")" ]
  umount "$work/small"
  github
}

part_broken_off() {
  load_scripts_from 0.7.91
  slow="/etc/systemd/system/proidentity.service.d"
  mkdir -p "$slow"
  printf '[Service]\nExecStop=/bin/sleep 4\n' > "$slow/slow.conf"

  # The terminal belongs to the script itself, or sudo gives it one of its own.
  for how in env sudo; do
    server new
    offer 0.7.91
    python3 "$tools/breakoff.py" hangup deactivating "$how" "$opt/update-release.sh" > "$work/first" 2>&1 &
    first=$!
    while_stopping
    run "$opt/update-release.sh"
    is "$how: a second update meanwhile is refused" eval '[ "$code" = 1 ] && says "another update is still running.*Nothing was changed"'
    run sh "$scripts/install-release.sh" "$repo" 0.7.91
    is "$how: and so is the installer" eval '[ "$code" = 1 ] && says "another update is still running.*Nothing was changed"'
    wait "$first"
    flock -w 180 /run/proidentity-update.lock true
    said="$(cat "$work/first")"
    is "$how: the connection is lost while the service stops: the update goes on" version_runs 0.7.91
    is "$how: and nothing of it is left" nothing_left
  done

  server new
  # An earlier one was killed while it copied.
  mkdir -p "$opt/.new/agents" "$opt/.new/migrations"
  touch "$opt/.new/agents/stale" "$opt/.new/migrations/stale"
  run python3 "$tools/breakoff.py" ctrl-c deactivating sudo "$opt/update-release.sh"
  is "Ctrl+C while the service stops: the update goes on" eval 'says "Updated ProIdentity Access server to 0.7.91" && version_runs 0.7.91'
  is "and takes nothing from an earlier one that was killed" eval '[ "$(ls "$opt/agents")" = agent-0.7.91.txt ] && [ ! -e "$opt/migrations/stale" ]'

  server new
  "$opt/update-release.sh" > "$work/first" 2>&1 &
  while_stopping
  pkill -KILL -f "$opt/update-release.sh"
  flock -w 60 /run/proidentity-update.lock true
  is "the updater is killed while the service stops: the server comes back by itself" answers
  updated "and the next run finishes it" 0.7.91 "Updated ProIdentity Access server to 0.7.91" "$opt/update-release.sh"
  rm -rf /tmp/tmp.* /var/tmp/tmp.*
  is "and nothing of the first one is left" nothing_left
  rm -r "$slow"
  systemctl daemon-reload

  # Without its database the new version can't start.
  server new
  systemctl stop mariadb
  run python3 "$tools/breakoff.py" ctrl-c activating sudo "$opt/update-release.sh"
  systemctl start mariadb
  is "Ctrl+C while it waits for the server: the way on is named" says "broken off halfway. Run this script again to finish it.*are in $opt/backups/pre-update"
  is "and the server runs" answers
  is "and nothing of it is left" nothing_left
  updated "and the next run finishes it" 0.7.91 "Updated ProIdentity Access server to 0.7.91" "$opt/update-release.sh"

  # Steps that fail: a file that not even root can change.
  server new
  chattr +i "$opt/bin/proidentity"
  refused "the program can't be replaced: nothing has changed" 1 "Operation not permitted.*Nothing was changed" "$opt/update-release.sh"
  chattr -i "$opt/bin/proidentity"
  chattr +i /etc/systemd/system/proidentity.service
  run "$opt/update-release.sh"
  chattr -i /etc/systemd/system/proidentity.service
  is "a later step fails: the way on is named, and the server runs" eval '[ "$code" = 1 ] && says "broken off halfway. Run this script again" && answers && not_off'
  updated "and the next run finishes it" 0.7.91 "Updated ProIdentity Access server to 0.7.91" "$opt/update-release.sh"

  # The list of keys that --recover replaces: as long as the old program is there, it
  # stays too.
  server new
  offer 0.7.91 withdrawn
  refused "a withdrawn key, before --recover" 1 "signed with a key that was withdrawn" "$opt/update-release.sh"
  offer 0.7.92 both-new
  chattr +i "$opt/bin/proidentity"
  typed="$new_code
"
  refused "--recover that is broken off" 1 "Nothing was changed" "$opt/update-release.sh" --recover
  typed=""
  chattr -i "$opt/bin/proidentity"
  offer 0.7.91
  refused "and the withdrawn key is still refused" 1 "signed with a key that was withdrawn" "$opt/update-release.sh"

  # A server that fails and is started again every five seconds.
  server new
  offer 0.7.91
  systemctl stop proidentity
  rm "$opt/bin/proidentity"
  printf '#!/bin/sh\nexit 1\n' > "$opt/bin/proidentity"
  chmod 755 "$opt/bin/proidentity"
  systemctl start proidentity
  sleep 1
  chattr +i "$opt/bin/proidentity"
  run "$opt/update-release.sh"
  chattr -i "$opt/bin/proidentity"
  is "a failing server isn't off after an update that is broken off" eval '[ "$code" = 1 ] && [ "$(systemctl is-active proidentity)" != inactive ]'
  mkdir -p "$work/slow"
  printf '#!/bin/sh\n[ "$1" != daemon-reload ] || sleep 7\nexec %s "$@"\n' "$(command -v systemctl)" > "$work/slow/systemctl"
  chmod 755 "$work/slow/systemctl"
  since="$(date '+%Y-%m-%d %H:%M:%S')"
  updated "a failing server is updated" 0.7.91 "Updated ProIdentity Access server to 0.7.91" env PATH="$work/slow:$PATH" "$opt/update-release.sh"
  is "and the new version starts only when everything is in place" [ "$(journalctl -u proidentity --since "$since" | grep -c 'migrations applied')" = 1 ]

  server new
  systemctl stop proidentity
  run "$opt/update-release.sh"
  is "a server that was stopped on purpose stays off" eval '[ "$code" = 0 ] && says "was not running and was not started" && [ "$(systemctl is-active proidentity)" = inactive ] && [ "$(cat "$opt/VERSION")" = 0.7.91 ]'
}

# Whoever can open the lock file can hold the lock, and then nobody could update any more.
part_lock() {
  lock=/run/proidentity-update.lock
  useradd -m mallory 2>/dev/null
  load_scripts_from 0.7.91
  server new
  offer 0.7.91
  rm -f "$lock"
  for script in "$opt/update-release.sh" "$scripts/install-release.sh"; do
    run sh "$script" "$repo"
    runuser -u mallory -- timeout 100 flock "$lock" sleep 100 >/dev/null 2>&1 &
    sleep 1
    run sh "$script" "$repo"
    is "${script##*/}: an ordinary user can't hold up updates" eval '[ "$code" = 0 ] && [ "$(stat -c "%U %a" "$lock")" = "root 600" ]'
    pkill -u mallory
    chmod 644 "$lock" # as an earlier version has left it
  done
}

# block FIRST: the commands in the guides that begin with this line.
block() {
  cat "$docs"/*.md | tr -d '\r' | awk -v first="$1" '
    /^```/ { if (on) exit; start = 1; next }
    start { start = 0; if (index($0, first) == 1) on = 1 }
    on { print }'
}

part_readme() {
  # For careful customers: check by hand, with a package that somebody else has packed.
  careful() { # LAST-LINE-HAS [TAR-OPTIONS]
    {
      block "sudo -s" | sed "/^sudo -s/d; s/^v=[0-9.]*/v=0.7.91/"
      block "mkdir package" | grep -e '^mkdir' -e "$1" | sed "${2:-}"
    } > "$work/careful.sh"
    typed="$(sed -n '/^release_key="/,/END PUBLIC KEY/p' "$releases/v0.7.91/install-release.sh" | sed 's/^release_key="//; s/"$//')
"
  }
  offer 0.7.91
  no_server
  careful install-release.sh
  run bash -e "$work/careful.sh"
  typed=""
  if [ "$code" = 0 ] && says "Signature Verified Successfully" && says "Install complete"; then pass "by hand: first installation"
  else fail "by hand: first installation" "exit code $code"; fi
  database
  systemctl start proidentity
  is "by hand: the server runs" answers

  server old
  careful update-release.sh
  updated "by hand: update of $old_version" 0.7.91 "Signature Verified Successfully.*Updated ProIdentity Access server to 0.7.91" bash -e "$work/careful.sh"
  server old
  careful update-release.sh 's/ --no-same-owner --no-same-permissions//'
  rm -rf /tmp/tmp.* /var/tmp/tmp.*
  refused "by hand: unpacked with the owner of the packer" 1 "only root can change.*Use these commands" bash -c "bash -e $work/careful.sh; code=\$?; rm -rf /tmp/tmp.* /var/tmp/tmp.*; exit \$code"
  typed=""

  # As the README said it until 0.7.40. Older guides still do.
  older_guide() { # LAST-LINE
    cat > "$work/commands.sh" <<'END'
d="$(sudo mktemp -d)"
for f in install-release.sh update-release.sh; do
  sudo curl -fsSL -o "$d/$f" "https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/$f"
done
END
    echo "$1" >> "$work/commands.sh"
  }
  server old
  older_guide 'sudo sh "$d/update-release.sh"'
  updated "commands of older guides: update of $old_version" 0.7.91 "The signature is good" bash -e "$work/commands.sh"
  no_server
  older_guide 'sudo sh "$d/install-release.sh" Pro-IT-Services/ProIdentity-Access'
  # Here the installer has to make up user and password of the database itself.
  run env -u PROIDENTITY_DATABASE_USER -u PROIDENTITY_DATABASE_PASS bash -e "$work/commands.sh"
  if [ "$code" = 0 ] && says "Install complete"; then pass "commands of older guides: first installation"
  else fail "commands of older guides: first installation" "exit code $code"; fi
  is "and it makes user and password of the database, without an error" \
    eval '! says "error" && says "database user: proidentity_[A-Za-z0-9]{8} " && says "database password: [A-Za-z0-9]{32} "'
  rm -rf /tmp/tmp.* /var/tmp/tmp.*
}

# --- all of it -----------------------------------------------------------------

prepare_machine
echo "== $(. /etc/os-release; echo "$PRETTY_NAME"), $(openssl version)"
# The two servers that the parts start from: one with the old release, one with 0.7.90.
if [ ! -f "$work/old.tar" ]; then
  old_server "$old" old
fi
if [ ! -f "$work/new.tar" ]; then
  part_first_installation
fi
for part in ${ONLY:-words shellcheck installer_again own_https set_up backup installer_broken_off updater_with_program updater_with_openssl old_updater ways_to_start folders recover loaded_halfway full_disk broken_off lock readme}; do
  "part_$part"
done
echo "== $passed passed, $failed failed"
[ "$failed" = 0 ]
