#!/usr/bin/env sh
set -eu

usage() {
  cat >&2 <<'EOF'
Usage: update-release.sh [--recover] [OWNER/REPO]

Checks the installed ProIdentity Access server version against the latest
GitHub release and installs the server package when a newer version exists.
Only packages with a valid signature of ProIdentity are installed.
Reports success only after the new server answers.

--recover updates to a version that is signed with a new key. It asks for the
code of this key, which you get by mail and on https://access.proidentity.cloud.

Environment:
  PROIDENTITY_REPO          default: Pro-IT-Services/ProIdentity-Access
  PROIDENTITY_INSTALL_DIR   default: /opt/proidentity
  PROIDENTITY_CONFIG_DIR    default: /etc/proidentity
  PROIDENTITY_SERVICE_NAME  default: proidentity
  PROIDENTITY_SERVER_OS     default: linux
  PROIDENTITY_SERVER_ARCH   default: amd64
  PROIDENTITY_FORCE_UPDATE  set to 1 to install the same version again
  PROIDENTITY_RELEASE_BASE  for tests: another place with a folder v<version> for
                            each release and a file "latest" with the newest one
EOF
}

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

# Whether folder $1 has an install-release.sh that only root can change. It counts
# what is right, so an error of find also says no.
only_root() {
  [ "$(find "$1" "$1/install-release.sh" -maxdepth 0 -user 0 ! -perm /022 2>/dev/null | wc -l)" = 2 ]
}

# What the installed program says about itself, from version 0.7.40 on.
about_program() {
  "$program" release-check --version 2>/dev/null | sed -n "s/^$1: //p"
}

stop_with_commands() {
  echo "ERROR: $1" >&2
  # An installed copy from before 0.7.40 would check no signature.
  if [ "$here" != "$install_dir" ] && only_root "$install_dir" && [ -n "$(about_program Version)" ]; then
    echo "Nothing was changed. Use the installed copy:" >&2
    echo "  sudo $install_dir/update-release.sh" >&2
    exit 1
  fi
  cat >&2 <<EOF
Nothing was changed. Use these commands:
  d="\$(sudo mktemp -d)"
  for f in install-release.sh update-release.sh; do
    sudo curl -fsSL -o "\$d/\$f" "https://github.com/$repo/releases/latest/download/\$f"
  done
  sudo sh "\$d/update-release.sh"
EOF
  exit 1
}

# If nobody has published anything for so long, somebody may hold it back.
compare_when_old() {
  day="$(about_program Date)"
  if [ -n "$day" ] && [ $(($(date +%s) - $(date -d "$day" +%s))) -gt 5184000 ]; then
    echo "This release is from $day. Compare with the version on $website."
  fi
}

# The old program needs its list of keys: it doesn't know by itself which are withdrawn.
name_key_list() {
  if [ -f "$backup_dir/release-keys.txt" ]; then
    echo "To go back, also put release-keys.txt from there into $install_dir."
  fi
}

# Runs however this script ends: no half files stay, and the person knows where the
# update stands.
at_end() {
  set +e
  trap '' HUP INT PIPE TERM
  rm -rf "$tmp" "$new"
  rm -f "$unit.new"
  case "$step" in
    copying)
      rm -rf "$backup_dir"
      rmdir "$install_dir/backups" 2>/dev/null
      echo "ERROR: the update was broken off. Nothing was changed." >&2
      ;;
    placed)
      echo "ERROR: the update to version $latest_version was broken off halfway. Run this script again" >&2
      echo "to finish it. The previous program and migrations are in $backup_dir." >&2
      name_key_list >&2
      ;;
  esac
  if [ "$stopped" = "1" ]; then
    systemctl start --no-block "$service_name.service"
  fi
}

# All of it stands in a function that is started last: of a file that was loaded only
# halfway, nothing runs.
main() {
  if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    usage
    exit 0
  fi
  recover="0"
  if [ "${1:-}" = "--recover" ]; then
    recover="1"
    shift
  fi

  # In a folder like /tmp, anybody could have put a file beside this script, or one
  # that a program takes for its settings. So: which folder is ours, then away.
  here="$(cd -P "$(dirname "$0")" && pwd)"
  cd /

  if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: run as root." >&2
    exit 1
  fi

  repo="${1:-${PROIDENTITY_REPO:-Pro-IT-Services/ProIdentity-Access}}"
  install_dir="${PROIDENTITY_INSTALL_DIR:-/opt/proidentity}"
  config_dir="${PROIDENTITY_CONFIG_DIR:-/etc/proidentity}"
  service_name="${PROIDENTITY_SERVICE_NAME:-proidentity}"
  version_file="$install_dir/VERSION"
  force="${PROIDENTITY_FORCE_UPDATE:-0}"
  program="$install_dir/bin/proidentity"
  new="$install_dir/.new"
  unit="/etc/systemd/system/$service_name.service"
  website="https://access.proidentity.cloud"

  require_cmd curl
  require_cmd sha256sum
  require_cmd sort
  require_cmd tar
  require_cmd systemctl
  require_cmd flock
  only_root "$here" ||
    stop_with_commands "this script needs install-release.sh beside it, in a folder that only root can change."

  # An update goes on without the connection it was started from. A second one must
  # not come between. Whoever can open this file can hold its lock for ever, so only
  # root can.
  lock="/run/$service_name-update.lock"
  (umask 077 && : >> "$lock") && chmod 600 "$lock"
  exec 9> "$lock"
  if ! flock -n 9; then
    echo "ERROR: another update is still running. Try again in a few minutes. Nothing was changed." >&2
    exit 1
  fi

  if [ -n "${PROIDENTITY_RELEASE_BASE:-}" ]; then
    latest_tag="$(curl -fsSL "$PROIDENTITY_RELEASE_BASE/latest" | tr -d ' \t\r\n')"
  else
    latest_tag="$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" | release_json_value tag_name)"
  fi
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

  new_key_code=""
  if [ "$recover" = "1" ]; then
    if [ "$local_version" != "unknown" ] && version_gt "$latest_version" "$local_version"; then
      echo "ERROR: the latest release is older than the installed version. Nothing was changed." >&2
      exit 1
    fi
    present_key="$(about_program "Release key")"
    if [ -z "$present_key" ]; then
      echo "ERROR: the installed program can't check a new key. Only versions from 0.7.40 on can. Nothing was changed." >&2
      exit 1
    fi
    echo ""
    echo "The present key of ProIdentity is $present_key. It is being replaced."
    echo "Type the code of the new key, from the mail or from $website."
    printf "Code of the new key: "
    read -r new_key_code || true
    if [ -z "$new_key_code" ]; then
      echo "" >&2
      echo "ERROR: without the code the update can't go on. Nothing was changed." >&2
      exit 1
    fi
  elif [ "$local_version" = "unknown" ]; then
    echo "Local version is unknown; installing latest release and writing $version_file."
  elif ! version_gt "$local_version" "$latest_version" &&
    { [ "$force" != "1" ] || [ "$local_version" != "$latest_version" ]; }; then
    echo "Already up to date."
    compare_when_old
    exit 0
  fi

  step="loading"
  stopped="0"
  # Not /tmp, which lies in memory on newer systems.
  tmp="$(TMPDIR="${TMPDIR:-/var/tmp}" mktemp -d)"
  trap at_end EXIT
  trap 'exit 1' HUP INT TERM

  # Only this script downloads, checks and unpacks. It says why if it refuses.
  sh "$here/install-release.sh" --fetch "$tmp" "$repo" "$latest_version" ${new_key_code:+"$new_key_code"} || exit $?
  [ -f "$tmp/package/bin/proidentity" ] ||
    stop_with_commands "$here/install-release.sh isn't complete: it ended without the package."

  # With Docker the package brings its own way: new files, a new image, and new containers.
  if [ -f "$config_dir/docker.env" ]; then
    sh "$tmp/package/docker/setup.sh" || exit $?
    [ "$recover" != "1" ] || rm -f "$install_dir/release-keys.txt"
    echo "Updated ProIdentity Access server to $latest_version."
    exit 0
  fi

  # Without one so far, the new version makes it and encrypts the secrets in the
  # database, which the previous version can't read then.
  storage_key="$(storage_key_file)"
  had_storage_key="0"
  if [ -e "$storage_key" ]; then
    had_storage_key="1"
  fi

  # Whatever needs space comes first, beside the old files and while the server runs.
  # After that only names change, so a full disk leaves no half program.
  backup_dir="$install_dir/backups/pre-update-$(date -u +%Y%m%d%H%M%S)"
  step="copying"
  mkdir -p "$backup_dir"
  if [ -f "$install_dir/bin/proidentity" ]; then
    cp "$install_dir/bin/proidentity" "$backup_dir/proidentity"
  fi
  for folder in migrations agents; do
    if [ -d "$install_dir/$folder" ]; then
      cp -R "$install_dir/$folder" "$backup_dir/$folder"
    fi
  done
  if [ -f "$version_file" ]; then
    cp "$version_file" "$backup_dir/VERSION"
  fi
  if [ "$recover" = "1" ] && [ -f "$install_dir/release-keys.txt" ]; then
    cp "$install_dir/release-keys.txt" "$backup_dir/release-keys.txt"
  fi

  install -d -o root -g root -m 0755 "$install_dir" "$install_dir/bin"
  [ -d "$config_dir" ] || install -d -m 0755 "$config_dir"
  rm -rf "$new"
  install -d -m 0755 "$new" "$new/migrations"
  install -m 0755 "$tmp/package/bin/proidentity" "$new/proidentity"
  cp -R "$tmp/package/migrations/." "$new/migrations/"
  if [ -d "$tmp/package/agents" ]; then
    cp -R "$tmp/package/agents" "$new/agents"
  fi
  for script in install-release.sh update-release.sh; do
    if [ -f "$tmp/package/$script" ]; then
      install -m 0755 "$tmp/package/$script" "$new/$script"
    fi
  done
  if [ -f "$tmp/package/systemd/proidentity.service" ]; then
    install -m 0644 "$tmp/package/systemd/proidentity.service" "$unit.new"
  fi
  printf "%s\n" "$latest_version" > "$new/VERSION"

  # From here until the server has been started again, neither a lost connection nor
  # Ctrl+C breaks the update off.
  trap '' HUP INT PIPE TERM

  # Only a server that was stopped on purpose stays off. A running one isn't stopped
  # here: systemd restarts it below in one step, whatever happens to this script.
  # "activating" is one that fails and is started every few seconds. It must not
  # begin with the new version before everything is in place.
  was_active="0"
  case "$(systemctl is-active "$service_name.service" 2>/dev/null || true)" in
    active|reloading|failed)
      was_active="1"
      ;;
    activating)
      was_active="1"
      stopped="1"
      systemctl stop "$service_name.service"
      ;;
  esac
  if [ "$was_active" = "1" ]; then
    echo "Starting version $latest_version and waiting until it answers"
  fi

  # Until VERSION is written this shows nothing but errors: without its terminal, any
  # output would end the script.
  step="placed"
  if ! mv -f "$new/proidentity" "$install_dir/bin/proidentity"; then
    step="copying"
    exit 1
  fi
  for folder in migrations agents; do
    if [ -d "$new/$folder" ]; then
      rm -rf "${install_dir:?}/$folder"
      mv "$new/$folder" "$install_dir/$folder"
    fi
  done
  for script in install-release.sh update-release.sh; do
    if [ -f "$new/$script" ]; then
      mv -f "$new/$script" "$install_dir/$script"
    fi
  done
  if [ -f "$unit.new" ]; then
    mv -f "$unit.new" "$unit"
  fi
  # It belongs to the keys that were replaced. The new program has its own.
  if [ "$recover" = "1" ]; then
    rm -f "$install_dir/release-keys.txt"
  fi

  systemctl daemon-reload
  systemctl enable --quiet "$service_name.service"

  if [ "$was_active" = "1" ]; then
    url="$(info_url)"
    started="1"
    systemctl restart "$service_name.service" || started="0"
    stopped="0"
    trap 'exit 1' INT TERM
    if [ "$started" = "0" ] || ! wait_for_server "$url"; then
      step="told"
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
      name_key_list >&2
      exit 1
    fi
  fi

  # Only now: with the version written earlier, the next run would call a server
  # that doesn't start up to date.
  mv -f "$new/VERSION" "$version_file"
  step="done"

  echo "Updated ProIdentity Access server to $latest_version."
  if [ "$was_active" != "1" ]; then
    echo "The service was not running and was not started: systemctl start $service_name"
  fi
  echo "Backup: $backup_dir"
  name_key_list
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
}

main "$@"
