#!/usr/bin/env bash
# Installs, updates and refuses with the finished files of a release, before it is
# public. release.ps1 verify runs it on each system (checks K10 and K11):
#
#   finished.sh FILES LAST FIRST FOREIGN CODE
#
# FILES are all files of the release. LAST and FIRST are the servers of the last release
# and of 0.7.25, each a package with its list of checksums: they update with their own
# updaters. FOREIGN is a server of tools/testrelease that is older and knows other keys.
# CODE is the short code of the key that has signed the release.
#
# It needs root, systemd and apt, and changes the machine for good, also its trusted
# certificates: only for machines that are set back afterwards.
set -u

files="$(realpath "$1")"
last="$(realpath "$2")"
first="$(realpath "$3")"
foreign="$(realpath "$4")"
key_code="$5"
tools="$(cd "$(dirname "$0")" && pwd)"
. "$tools/machine.sh"

package="$(basename "$files"/ProIdentity-Access-Server-*-linux-amd64.tar.gz)"
version="${package#ProIdentity-Access-Server-}"
version="${version%-linux-amd64.tar.gz}"

offer() { publish "$files" "$version"; }
said_by_program() { "$opt/bin/proidentity" release-check --version | sed -n "s/^$1: //p"; }

# refusals WHO WRONG COMMAND...: three false releases, whoever checks. WRONG is what it
# says to a package that isn't the signed one.
refusals() {
  who="$1" wrong="$2"
  shift 2
  offer
  printf 'x' | dd of="$base/v$version/$package" bs=1 seek=1000000 conv=notrunc 2>/dev/null
  refused "$who: one byte of the package changed" 1 "$wrong" "$@"
  offer
  rm "$base/v$version"/*.release.sig
  refused "$who: no signature" 1 "$version has no signature of ProIdentity" "$@"
  # An older package, with its own signature if it has one.
  offer
  for end in tar.gz release.txt release.sig; do
    for file in "$last"/*-linux-amd64."$end"; do
      [ ! -f "$file" ] || cp "$file" "$base/v$version/${package%.tar.gz}.$end"
    done
  done
  refused "$who: an older package under this number" 1 "$wrong|is version|version:" "$@"
}

prepare_machine
echo "== $(. /etc/os-release; echo "$PRETTY_NAME"), $(openssl version), version $version"

# --- a first installation, with the commands of the README ---------------------

no_server
offer
load_scripts
refusals "first installation" "the signature is for another package" sh "$scripts/install-release.sh" "$repo"
is "first installation: nothing is there after a refusal" [ ! -e "$opt" ]
offer
run sh "$scripts/install-release.sh" "$repo"
is "first installation" eval '[ "$code" = 0 ] && says "Installing version $version of 20.*Install complete"'
database
systemctl start proidentity
is "the server runs" answers
is "it is version $version" [ "$(said_by_program Version)" = "$version" ]
is "it knows the release key $key_code" [ "$(said_by_program "Release key")" = "$key_code" ]
is "the scripts belong to root" [ "$(stat -c '%U %a' "$opt" "$opt/install-release.sh" "$opt/update-release.sh" | sort -u)" = "root 755" ]
is "the scripts are the ones of the release" eval 'cmp -s "$opt/install-release.sh" "$files/install-release.sh" && cmp -s "$opt/update-release.sh" "$files/update-release.sh"'
save new

# --- its own updater ------------------------------------------------------------

refusals "its own updater" "damaged or was changed" env PROIDENTITY_FORCE_UPDATE=1 "$opt/update-release.sh"
offer
updated "its own updater, the same version again" "$version" "The signature is good: version $version" env PROIDENTITY_FORCE_UPDATE=1 "$opt/update-release.sh"

# --- updates from older servers, with their own updaters ------------------------

for folder in "$last" "$first"; do
  old_server "$folder" old
  offer
  updated "update of $installs with its own updater" "$version" "Updated ProIdentity Access server to $version" "$opt/update-release.sh"
  server old
  # The loaded scripts check with OpenSSL, as long as the program can't.
  if "$opt/bin/proidentity" release-check --supported 2>/dev/null | grep -qx 1; then
    refusals "the updater of $installs" "damaged or was changed" "$opt/update-release.sh"
  else
    load_scripts
    refusals "update of $installs with the loaded scripts" "the signature is for another package" sh "$scripts/update-release.sh"
  fi
done

# --- a server that doesn't know the key -----------------------------------------

old_server "$foreign" foreign
offer
refused "a server with other keys" 3 "signed with a key that this server doesn't know" "$opt/update-release.sh"
typed="0000-0000-0000-0000
"
refused "a server with other keys, --recover with another code" 1 "isn't signed with the key that has this code" "$opt/update-release.sh" --recover
typed="$key_code
"
updated "a server with other keys, --recover with the right code" "$version" "Updated ProIdentity Access server to $version" "$opt/update-release.sh" --recover
typed=""
is "from then on it knows the key" [ "$(said_by_program "Release key")" = "$key_code" ]
no_server

# --- a new virtual machine on Proxmox -------------------------------------------

offer
: > "$work/log"
releases="$work/finished"
mkdir -p "$releases"
ln -sfn "$files" "$releases/v$version"
said="$(bash "$tools/proxmox.sh" "$releases" "$version" 2>&1)"
is "the Proxmox script makes a VM with this release" says "== [1-9][0-9]* passed, 0 failed"
is "and asks only for files of this release" eval \
  '[ -s "$work/log" ] && ! grep -qv "^github.com/$repo/releases/download/v$version/" "$work/log"'

echo "== $passed passed, $failed failed"
[ "$failed" = 0 ]
