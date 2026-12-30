#!/bin/sh
# Adds this Linux device or this Mac to a server of ProIdentity Access. The Access app and the panel
# give the whole line, which loads this script and runs it as root with the server's address and a code. The
# checksums of the four programs stand in here, and that of this script in the line. So with a line from the
# app nobody can put another program in between, not even the server.
#
# On a device that has the agent already, it only brings another program and address. To take it away:
#
#	sudo proidentity-agent remove
#
# With the word "scanner" at the end it makes this Linux machine one that checks copied files for threats, for everybody.
# That is a service of its own, proidentity-scanner, beside an agent if there is one. With "scanner-eset" the ESET that is
# installed and activated here already checks each file, too. That stays so until the scanner is taken away.
set -eu
umask 022
# Never the person's own: on a Mac an ordinary folder of Homebrew can stand first in it.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
name=proidentity-agent
eset=

# Everything stands in functions, so nothing happens if only a part of this script arrives.
main() {
	# Perhaps this terminal comes through the very agent that ends below, and closes then. All of it has to be done anyway.
	trap '' HUP
	[ "$(id -u)" = 0 ] || stop "Only root can do this. Copy the whole line, with sudo in it."
	case "$#${3:-}" in
	2) ;;
	3scanner) name=proidentity-scanner ;;
	3scanner-eset) name=proidentity-scanner eset=/var/lib/proidentity-scanner/eset ;;
	*) stop "The address or the code is missing. Copy the whole line." ;;
	esac
	code=$2
	[ "$code" != - ] || read -r code # so nobody sees it in the list of processes
	# "https://192.0.2.10:7443,https://vpn.example.com": here this server answers at the first one, and the last one is its web address.
	from=${1%%,*} address=${1##*,}
	case "$(uname -s)" in
	Darwin) mac ;;
	*) linux ;;
	esac
	case $system in
	linux-amd64) sum=@linux-amd64@ ;;
	linux-arm64) sum=@linux-arm64@ ;;
	darwin-amd64) sum=@darwin-amd64@ ;;
	darwin-arm64) sum=@darwin-arm64@ ;;
	esac

	# Not in /tmp, where some servers let nothing run.
	mkdir -p "$dir"
	new="$(mktemp "$dir/new.XXXXXX")"
	trap 'rm -f "$new"; rmdir "$dir" 2> /dev/null || true' EXIT
	# In another network a stranger can have the local address. Whoever stops giving, or takes minutes for it there, isn't waited for.
	most=
	[ "$from" = "$address" ] || most="--max-time 120"
	load "$from" $most || load "$address" || stop "The server hasn't given the released program. Nothing was done."
	chmod 0755 "$new"
	[ $name = proidentity-agent ] || {
		[ ! -d /var/lib/proidentity-scanner/eset ] || eset=/var/lib/proidentity-scanner/eset # chosen before
		[ -z "$eset" ] || "$new" eset-check || stop "Nothing was changed."
		tools
	}
	account
	printf '%s\n' "$code" | "$new" setup "$address" - || {
		[ -e "$service" ] || "$new" remove > /dev/null 2>&1 || true # nothing stays of a first try
		exit 1
	}
	[ -z "$eset" ] || install -d -o $user -g pi-eset -m 0750 "$eset" # the scanner's files for ESET. That they are here is the choice
	mkdir -p /usr/local/bin
	ln -sfn "$dir/bin/agent" /usr/local/bin/$name
	begin
	echo "It runs. Now add it in the Access app. If the app shows a short code, it has to be this one:"
	echo
	# Never through that link: on some Macs the folder belongs to a person, and any program of his can swap it.
	"$dir/bin/agent" status wait || true
	after
}

# load gets the program from this address. Only its checksum decides, so the certificate of the web server doesn't matter (-k). At an IP address it
# mostly has none that counts. A slow line is fine, one that stands still isn't.
load() {
	at=$1
	shift
	curl -fsSk --proto =https --connect-timeout 5 --speed-limit 1000 --speed-time 10 "$@" -o "$new" "$at/api/v1/remote/agent/program?system=$system" &&
		[ "$( (sha256sum "$new" || shasum -a 256 "$new") 2> /dev/null | cut -c 1-64)" = $sum ]
}

stop() {
	echo "$1" >&2
	exit 1
}

# What differs between the two: names, the service (begin, after) and its account.

linux() {
	[ -d /run/systemd/system ] || stop "This system has no systemd, so the agent can't run here."
	case "$(uname -m)" in
	x86_64) system=linux-amd64 ;;
	aarch64) system=linux-arm64 ;;
	*) stop "There is no agent for this kind of processor: $(uname -m)" ;;
	esac
	user=$name dir=/opt/$name service=/etc/systemd/system/$name.service

	begin() {
		unit > $service
		[ -z "$eset" ] || unit eset > /etc/systemd/system/proidentity-eset.service
		systemctl daemon-reload
		[ -z "$eset" ] || {
			systemctl enable --quiet proidentity-eset
			systemctl restart proidentity-eset
		}
		systemctl enable --quiet $name
		systemctl restart $name
	}
	after() { :; }
	account() {
		more=
		[ $name = proidentity-agent ] || more="pi-box1 pi-box2 pi-box3 pi-box4" # each file is opened as one of these, who has nothing
		[ -z "$eset" ] || more="$more pi-eset"
		for u in $user $more; do
			id $u > /dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/$name --no-create-home --shell /usr/sbin/nologin $u
		done
	}
}

# What looks into the files comes from the packages of the system, and so do its updates.
tools() {
	command -v apt-get > /dev/null || stop "Checking files needs Debian 12, Ubuntu 22.04 or newer. On other systems it runs in Docker: docker/scanner.sh in the folder of the server."
	export DEBIAN_FRONTEND=noninteractive
	echo "Loading ClamAV and what opens archives ..."
	apt-get update -qq < /dev/null
	apt-get install -qq --no-install-recommends clamav clamav-freshclam 7zip qpdf innoextract < /dev/null > /dev/null
	# Only where the section non-free is switched on. Without these two, RAR files count as not checked.
	apt-get install -qq --no-install-recommends 7zip-rar libclamunrar < /dev/null > /dev/null 2>&1 ||
		echo "This system doesn't bring what opens RAR files, so they count as not checked. On Debian, add the section non-free and run the line again."
	systemctl enable --quiet --now clamav-freshclam
}

mac() {
	[ $name = proidentity-agent ] || stop "Only a Linux machine can check files for others."
	[ "$(sw_vers -productVersion | cut -d . -f 1)" -ge 13 ] || stop "The agent needs macOS 13 or newer."
	system=darwin-amd64
	[ "$(sysctl -n hw.optional.arm64 2> /dev/null)" != 1 ] || system=darwin-arm64
	user=_proidentityagent dir="/Library/ProIdentity Agent" label=com.proitservices.proidentity.agent
	service=/Library/LaunchDaemons/$label.plist

	begin() {
		# If somebody has ever switched Remote Login on, macOS has made them.
		ls /etc/ssh/ssh_host_*_key > /dev/null 2>&1 || ssh-keygen -A > /dev/null
		launchctl bootout system/$label 2> /dev/null || true
		n=0 # it only says that it should end
		while [ $n -lt 30 ] && launchctl print system/$label > /dev/null 2>&1; do
			n=$((n + 1))
			sleep 1
		done
		unit > $service
		launchctl enable system/$label
		launchctl bootstrap system $service
	}
	after() {
		nc -z 127.0.0.1 22 > /dev/null 2>&1 || printf '\nRemote Login is switched off on this Mac, so nobody can open a terminal here yet. Switch it on:\nSystem Settings > General > Sharing > Remote Login.\n'
	}
	# macOS may ask whether Terminal may administer this computer.
	account() {
		! dscl . -read /Users/$user UniqueID > /dev/null 2>&1 || return 0
		n=400
		while [ -n "$(dscl /Search -search /Users UniqueID $n)$(dscl /Search -search /Groups PrimaryGroupID $n)" ]; do
			n=$((n + 1))
			[ $n -lt 500 ] || stop "This Mac has no free number for the agent's account."
		done
		while read -r kind key value; do
			dscl . -create /$kind/$user "$key" "$value" < /dev/null || {
				dscl . -delete /Users/$user 2> /dev/null || true
				dscl . -delete /Groups/$user 2> /dev/null || true
				stop "macOS hasn't let this window make an account for the agent, so nothing was changed. Run the line again and allow it when macOS asks. If it doesn't ask: System Settings > Privacy & Security > Full Disk Access > Terminal."
			}
		done << LIST
Groups PrimaryGroupID $n
Groups RealName ProIdentity Agent
Groups Password *
Users UniqueID $n
Users PrimaryGroupID $n
Users RealName ProIdentity Agent
Users Password *
Users UserShell /usr/bin/false
Users NFSHomeDirectory /var/empty
Users IsHidden 1
LIST
		# macOS has added this by itself. Without it nobody can sign in as this account.
		dscl . -delete /Users/$user AuthenticationAuthority 2> /dev/null || true
	}
}

# unit is what the system reads about the service.
unit() {
	case ${1:-$system} in
	eset) cat << 'UNIT' ;;
@ESET@
UNIT
	darwin-*) cat << 'UNIT' ;;
@MAC@
UNIT
	*) [ $name = proidentity-agent ] && cat << 'UNIT' || cat << 'SCANNER' ;;
@LINUX@
UNIT
@SCANNER@
SCANNER
	esac
}

main "$@"
