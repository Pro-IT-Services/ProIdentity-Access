#!/usr/bin/env sh
set -eu

usage() {
  cat >&2 <<'EOF'
Usage: update-release.sh [OWNER/REPO]

Checks the installed ProIdentity Access server version against the latest
GitHub release and installs the server package when a newer version exists.
Reports success only after the new server answers.

Environment:
  PROIDENTITY_REPO          default: Pro-IT-Services/ProIdentity-Access
  PROIDENTITY_INSTALL_DIR   default: /opt/proidentity
  PROIDENTITY_CONFIG_DIR    default: /etc/proidentity
  PROIDENTITY_SERVICE_NAME  default: proidentity
  PROIDENTITY_SERVER_OS     default: linux
  PROIDENTITY_SERVER_ARCH   default: amd64
  PROIDENTITY_FORCE_UPDATE  set to 1 to reinstall even when not newer
EOF
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  usage
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root." >&2
  exit 1
fi

repo="${1:-${PROIDENTITY_REPO:-Pro-IT-Services/ProIdentity-Access}}"
target_os="${PROIDENTITY_SERVER_OS:-linux}"
target_arch="${PROIDENTITY_SERVER_ARCH:-amd64}"
install_dir="${PROIDENTITY_INSTALL_DIR:-/opt/proidentity}"
config_dir="${PROIDENTITY_CONFIG_DIR:-/etc/proidentity}"
service_name="${PROIDENTITY_SERVICE_NAME:-proidentity}"
version_file="$install_dir/VERSION"
force="${PROIDENTITY_FORCE_UPDATE:-0}"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: $1 is required." >&2
    exit 1
  fi
}

version_gt() {
  current="$1"
  latest="$2"
  [ "$current" != "$latest" ] || return 1
  newest="$(printf '%s\n%s\n' "$current" "$latest" | sort -V | tail -n 1)"
  [ "$newest" = "$latest" ]
}

release_json_value() {
  key="$1"
  sed -n "s/.*\"$key\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n 1
}

# A setting of the server's environment, from the same places systemd takes it.
env_value() {
  value="$(sed -n "s/^[[:space:]]*$1=//p" "$config_dir/proidentity.env" 2>/dev/null | tail -n 1 | tr -d "\"' \t\r")"
  if [ -z "$value" ]; then
    value="$(systemctl show "$service_name.service" -p Environment --value 2>/dev/null |
      tr ' ' '\n' | sed -n "s/^\"\{0,1\}$1=//p" | tail -n 1 | tr -d "\"'")"
  fi
  printf '%s' "$value"
}

# host or port from the server section of config.yaml.
config_value() {
  awk -v key="$1:" '
    /^[^ \t#]/ { in_server = ($1 == "server:") }
    in_server && $1 == key { print $2; exit }
  ' "$config_dir/config.yaml" 2>/dev/null | tr -d "\"'\r"
}

# Where the server keeps its storage key, found the way the server finds it.
storage_key_file() {
  file="$(env_value PROIDENTITY_STORAGE_KEY_FILE)"
  if [ -z "$file" ]; then
    file="$(sed -n 's/^[[:space:]]*storage_key_file:[[:space:]]*//p' "$config_dir/config.yaml" 2>/dev/null |
      head -n 1 | sed 's/[[:space:]]#.*//' | tr -d "\"' \t\r")"
  fi
  case "$file" in
    "") file="$config_dir/storage.key" ;;
    /*) ;;
    *) file="$config_dir/$file" ;;
  esac
  printf '%s' "$file"
}

# Where the server answers without a sign-in, as seen from this machine.
info_url() {
  host="$(env_value PROIDENTITY_SERVER_HOST)"
  [ -n "$host" ] || host="$(config_value host)"
  port="$(env_value PROIDENTITY_SERVER_PORT)"
  [ -n "$port" ] || port="$(config_value port)"
  case "$host" in
    ""|0.0.0.0|::|"[::]") host="127.0.0.1" ;;
    "["*) ;;
    *:*) host="[$host]" ;;
  esac
  printf 'http://%s:%s/api/v1/info' "$host" "${port:-8080}"
}

# Waits up to two minutes: the server applies database changes first.
wait_for_server() {
  tries=0
  while [ "$tries" -lt 60 ]; do
    if curl -fsS --noproxy '*' --max-time 5 -o /dev/null "$1" 2>/dev/null; then
      return 0
    fi
    tries=$((tries + 1))
    sleep 2
  done
  return 1
}

require_cmd curl
require_cmd sha256sum
require_cmd sort
require_cmd tar
require_cmd systemctl

latest_tag="$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" | release_json_value tag_name)"
if [ -z "$latest_tag" ]; then
  echo "ERROR: could not determine latest release for $repo." >&2
  exit 1
fi
latest_version="${latest_tag#v}"

local_version="unknown"
if [ -f "$version_file" ]; then
  local_version="$(tr -d ' \t\r\n' < "$version_file")"
fi

echo "Installed version: $local_version"
echo "Latest release:    $latest_version"

if [ "$force" != "1" ] && [ "$local_version" != "unknown" ] && ! version_gt "$local_version" "$latest_version"; then
  echo "Already up to date."
  exit 0
fi

if [ "$local_version" = "unknown" ]; then
  echo "Local version is unknown; installing latest release and writing $version_file."
fi

asset="ProIdentity-Access-Server-$latest_version-$target_os-$target_arch.tar.gz"
sums="ProIdentity-Access-$latest_version-SHA256SUMS.txt"
base_url="https://github.com/$repo/releases/download/v$latest_version"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "Downloading $asset"
curl -fL "$base_url/$asset" -o "$tmp/$asset"
curl -fL "$base_url/$sums" -o "$tmp/$sums"

(
  cd "$tmp"
  tr -d '\r' < "$sums" > "$sums.lf"
  if ! awk -v file="$asset" '
    $1 ~ /^[0-9a-fA-F]{64}$/ && ($2 == file || $2 == "*" file) {
      print
      found = 1
    }
    END { exit found ? 0 : 1 }
  ' "$sums.lf" > "$asset.sha256"; then
    echo "ERROR: checksum file does not contain an entry for $asset" >&2
    cat "$sums.lf" >&2
    exit 1
  fi
  sha256sum -c "$asset.sha256"
)

mkdir -p "$tmp/package"
tar -xzf "$tmp/$asset" -C "$tmp/package"

# Without one so far, the new version makes it and encrypts the secrets in the
# database, which the previous version can't read then.
storage_key="$(storage_key_file)"
had_storage_key="0"
if [ -e "$storage_key" ]; then
  had_storage_key="1"
fi

backup_dir="$install_dir/backups/pre-update-$(date -u +%Y%m%d%H%M%S)"
mkdir -p "$backup_dir"
if [ -f "$install_dir/bin/proidentity" ]; then
  cp "$install_dir/bin/proidentity" "$backup_dir/proidentity"
fi
if [ -d "$install_dir/migrations" ]; then
  cp -R "$install_dir/migrations" "$backup_dir/migrations"
fi
if [ -f "$version_file" ]; then
  cp "$version_file" "$backup_dir/VERSION"
fi

# "activating" and "failed" are a server that should run and can't, for example
# after an update that failed: only one that was stopped on purpose stays off.
was_active="0"
case "$(systemctl is-active "$service_name.service" 2>/dev/null || true)" in
  active|activating|reloading|failed)
    was_active="1"
    systemctl stop "$service_name.service"
    ;;
esac

install -d -m 0755 "$install_dir/bin" "$install_dir/migrations" "$config_dir"
install -m 0755 "$tmp/package/bin/proidentity" "$install_dir/bin/proidentity"

rm -rf "$install_dir/migrations"
install -d -m 0755 "$install_dir/migrations"
cp -R "$tmp/package/migrations/." "$install_dir/migrations/"

if [ -f "$tmp/package/systemd/proidentity.service" ]; then
  install -m 0644 "$tmp/package/systemd/proidentity.service" "/etc/systemd/system/$service_name.service"
fi
if [ -f "$tmp/package/install-release.sh" ]; then
  install -m 0755 "$tmp/package/install-release.sh" "$install_dir/install-release.sh"
fi
if [ -f "$tmp/package/update-release.sh" ]; then
  install -m 0755 "$tmp/package/update-release.sh" "$install_dir/update-release.sh"
fi

systemctl daemon-reload
systemctl enable "$service_name.service" >/dev/null

if [ "$was_active" = "1" ]; then
  url="$(info_url)"
  echo "Starting version $latest_version and waiting until it answers"
  if ! systemctl start "$service_name.service" || ! wait_for_server "$url"; then
    echo "ERROR: version $latest_version is installed, but the server doesn't answer at $url." >&2
    echo "Last log lines:" >&2
    journalctl -u "$service_name.service" -n 30 --no-pager >&2 || true
    echo "" >&2
    echo "Large databases can take longer: check with  systemctl status $service_name" >&2
    echo "When the cause is fixed, run this script again to finish the update." >&2
    echo "The previous program and migrations are in $backup_dir. To go back to them," >&2
    echo "also restore the database backup you made before the update." >&2
    if [ "$had_storage_key" = "0" ] && [ -e "$storage_key" ]; then
      echo "After that the next update only starts when you run this once, with its version:" >&2
      echo "  $install_dir/bin/proidentity storage-key encrypt $config_dir/config.yaml" >&2
      echo "or when you have moved $storage_key to another folder." >&2
      echo "Move it only if no encrypted database or backup needs it any more." >&2
    fi
    if [ "$had_storage_key" = "0" ]; then
      echo "" >&2
      echo "Instead of restoring the backup, you can keep the database. Then, before you" >&2
      echo "go back, stop the service and run:" >&2
      echo "  $install_dir/bin/proidentity storage-key decrypt $config_dir/config.yaml" >&2
    fi
    exit 1
  fi
fi

# Only now: with the version written earlier, the next run would call a server
# that doesn't start up to date.
printf "%s\n" "$latest_version" > "$version_file"

echo "Updated ProIdentity Access server to $latest_version."
if [ "$was_active" != "1" ]; then
  echo "The service was not running and was not started: systemctl start $service_name"
fi
echo "Backup: $backup_dir"
if [ "$had_storage_key" = "0" ]; then
  echo ""
  echo "New: the server encrypts the secrets in the database, with a key that its"
  echo "first start makes:"
  echo "  $storage_key"
  echo "Copy this file to a safe place, apart from the database backups: without it,"
  echo "everyone has to set up 2FA and devices again."
  echo "Before going back to version $local_version, stop the service and run:"
  echo "  $install_dir/bin/proidentity storage-key decrypt $config_dir/config.yaml"
else
  echo "The storage key $storage_key is not in this backup. Keep a copy of it"
  echo "in a safe place, apart from the database backups."
fi
