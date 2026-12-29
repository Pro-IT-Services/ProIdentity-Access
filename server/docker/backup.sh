#!/usr/bin/env sh
# "proidentity backup" for a server that was built from this source: into /var/backups/proidentity, or the folder
# that is named. PROIDENTITY_BACKUP_GPG_KEY names a file with a GPG public key, and then the backup is encrypted.
set -eu
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
exec sh "$here/../install-release.sh" backup "$@"
