#!/usr/bin/env sh
set -eu
. "$(dirname "$0")/common.sh"

# With -v, this also deletes the database and the storage key.
compose down "$@"

