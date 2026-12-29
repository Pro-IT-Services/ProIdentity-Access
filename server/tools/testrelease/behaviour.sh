#!/usr/bin/env bash
# K19: does this server set up the firewall like the last release? Run it as root on a new
# server without any VPN, on a machine that is set back afterwards:
#
#   behaviour.sh              compares with last-release/firewall.txt
#   behaviour.sh --write      writes that file, on a server of the last release
#
# A difference that is wanted stands in last-release/expected-changes.txt, with the reason.
set -eu
tools="$(cd "$(dirname "$0")" && pwd)"
. "$tools/vpn.sh"
last="$tools/last-release"

course
now="$(mktemp)"
{
  for table in filter nat mangle; do
    iptables -t "$table" -S | sed "s/^/ipv4 $table /"
    ip6tables -t "$table" -S 2>/dev/null | sed "s/^/ipv6 $table /"
  done
} | tr -s ' ' > "$now" # older versions write some spaces twice
if [ "${1:-}" = "--write" ]; then
  cp "$now" "$last/firewall.txt"
  exit 0
fi
# The lines of diff that begin with - or +, without the ones that are expected.
if diff <(sed 's/\r$//' "$last/firewall.txt") "$now" | sed -n 's/^< /- /p; s/^> /+ /p' |
  grep -vxF -f <(sed -n 's/\r$//; s/^\([-+] .*[^ ]\)  *# .*/\1/p' "$last/expected-changes.txt"); then
  echo "K19: the firewall differs from the last release, see above" >&2
  exit 1
fi
echo "The firewall is the one of the last release."
