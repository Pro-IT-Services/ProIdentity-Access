#!/bin/bash
# Looks into a finished package: which macOS and which processor does it allow?
#
#   installer/darwin/check_package.sh PACKAGE 13.0 arm64
set -euo pipefail

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
pkgutil --expand "$1" "$WORK/package"
DISTRIBUTION="$WORK/package/Distribution"

fail() { echo "ERROR: $1: $2" >&2; exit 1; }

[ -f "$DISTRIBUTION" ] || fail "$1" "it says nowhere which macOS it needs (productbuild)"
versions=$(xmllint --xpath '//allowed-os-versions/os-version/@min' "$DISTRIBUTION" 2>/dev/null | tr -d ' \n') || true
[ "$versions" = "min=\"$2\"" ] || fail "$1" "it allows macOS '$versions', not $2 and newer"
processors=$(xmllint --xpath 'string(//options/@hostArchitectures)' "$DISTRIBUTION" 2>/dev/null) || true
[ "$processors" = "$3" ] || fail "$1" "it allows the processors '$processors', not only $3"
# The second lock stands before anything is stopped.
preinstall=$(find "$WORK/package" -path '*/Scripts/preinstall')
[ -n "$preinstall" ] && grep -q "^MIN_MACOS=$2\$" "$preinstall" || fail "$1" "its preinstall script doesn't check for macOS $2"
echo "  Package allows macOS $versions, processor $processors"
