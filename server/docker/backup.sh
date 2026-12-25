#!/usr/bin/env sh
# Writes a dump of the database to docker/backups. With
# PROIDENTITY_BACKUP_GPG_KEY set to a file with a GPG public key, it's encrypted.
set -eu
# The dump has the password hashes and the names, addresses and connections of all
# users. Its secrets are encrypted with the storage key, which isn't in it.
umask 077
. "$(dirname "$0")/common.sh"

gpg_key="${PROIDENTITY_BACKUP_GPG_KEY:-}"
if [ -n "$gpg_key" ]; then
  command -v gpg >/dev/null 2>&1 || { echo "ERROR: gpg is required for PROIDENTITY_BACKUP_GPG_KEY." >&2; exit 1; }
  [ -r "$gpg_key" ] || { echo "ERROR: cannot read $gpg_key." >&2; exit 1; }
fi

ensure_env
backup_dir="$SCRIPT_DIR/backups"
mkdir -p "$backup_dir"
chmod 700 "$backup_dir"
stamp="$(date +%Y%m%d-%H%M%S)"
out="$backup_dir/proidentity-db-$stamp.sql.gz"
tmp="$(mktemp -d "$backup_dir/.new.XXXXXXXXXX")"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

# Into a file first: piped into gzip, a failed dump would look like a good one.
if ! compose exec -T db sh -c 'mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" "$MARIADB_DATABASE"' > "$tmp/db.sql"; then
  echo "ERROR: the database dump failed. No backup was made." >&2
  exit 1
fi
if ! tail -n 5 "$tmp/db.sql" | grep -q '^-- Dump completed'; then
  echo "ERROR: the database dump is incomplete. No backup was made." >&2
  exit 1
fi
gzip "$tmp/db.sql"

if [ -n "$gpg_key" ]; then
  gpg --batch --yes --recipient-file "$gpg_key" --output "$tmp/db.sql.gz.gpg" --encrypt "$tmp/db.sql.gz"
  out="$out.gpg"
  mv "$tmp/db.sql.gz.gpg" "$out"
else
  mv "$tmp/db.sql.gz" "$out"
  echo "WARNING: this backup is NOT encrypted. Whoever can read it has the password hashes and personal data of all users." >&2
  echo "Set PROIDENTITY_BACKUP_GPG_KEY to a file with your GPG public key, or encrypt it before it leaves this machine." >&2
fi
echo "This backup can't be used without the storage key. Keep a copy of that apart from it:" >&2
echo "  docker compose cp proidentity:/var/lib/proidentity/storage.key <other place>/" >&2
echo "$out"
