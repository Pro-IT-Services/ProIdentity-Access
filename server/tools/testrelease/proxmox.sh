#!/usr/bin/env bash
# Runs the Proxmox script with commands that only write down what they are asked for:
#
#   proxmox.sh RELEASES [VERSION]
#
# RELEASES is as for cases.sh. It needs root, but no Proxmox. The file for the first
# start of the VM stays in /srv/proxmox/snippets. With VERSION, for finished.sh, it makes
# one VM with this finished release, from the stand-in for GitHub that runs then.
set -u

releases="$(realpath "$1")"
version="${2:-0.7.91}"
work="/srv/proxmox"
base="$work/base"
passed=0
failed=0

rm -rf "$work"
mkdir -p "$work/bin" "$work/snippets" "$work/images"

# Every question gets its default answer, a menu its first entry.
cat > "$work/bin/dialog" <<'END'
#!/usr/bin/env bash
while [ "$#" -gt 0 ]; do
  case "$1" in
    --inputbox|--passwordbox)
      answer="${5:-}"
      case "$2" in
        *"image URL"*) answer="$IMAGE" ;;
        *"release version"*) answer="${WANT_VERSION:-$answer}" ;;
      esac
      printf '%s' "$answer" >&2
      exit 0 ;;
    --menu)
      answer="$6"
      case "$2" in *"be reached"*) answer="${WANT_WAY:-$answer}" ;; esac
      printf '%s' "$answer" >&2
      exit 0 ;;
    --yesno) exit 0 ;;
    --msgbox) printf 'MSG %s\n' "$2" >> /srv/proxmox/said; exit 0 ;;
  esac
  shift
done
END
cat > "$work/bin/qm" <<'END'
#!/usr/bin/env bash
echo "$*" >> /srv/proxmox/qm
case "$1" in
  status) exit 1 ;;
  config) echo "unused0: local:vm-120-disk-0" ;;
esac
END
cat > "$work/bin/pvesm" <<'END'
#!/usr/bin/env bash
case "$1" in
  status) printf 'Name Type Status\nlocal dir active\n' ;;
  path) echo "/srv/proxmox/snippets/${2##*/}" ;;
esac
END
chmod 755 "$work"/bin/*

offer() {
  rm -rf "$base"
  mkdir -p "$base"
  cp -r "$releases/v$1" "$base/v$1"
  if [ -n "${2:-}" ]; then
    for end in txt sig; do cp "$base/v$1/cases/$2.release.$end" "$base/v$1/ProIdentity-Access-Server-$1-linux-amd64.release.$end"; done
  fi
}

# The image stands in the folder that the script uses on Proxmox.
image="/var/lib/vz/template/iso/proidentity-debian-13-generic-amd64.qcow2"
echo "an image" > "$work/images/debian.qcow2"
(cd "$work/images" && sha512sum debian.qcow2 > SHA512SUMS)

# start [NAME=VALUE...]: the script of the offered release, in a terminal of its own.
start() {
  rm -f "$work/said" "$work/qm" "$work"/snippets/*
  touch "$work/said" "$work/qm"
  script="$(ls "$base"/v*/proidentity-vm.sh)"
  env PATH="$work/bin:$PATH" IMAGE="file://$work/images/debian.qcow2" PROIDENTITY_RELEASE_BASE="${BASE-file://$base}" \
    PROIDENTITY_VM_LOG="$work/log" PROIDENTITY_INSTALL_DIR="$work/no-server-here" "$@" script -qec "bash $script" /dev/null > "$work/out" 2>&1 < /dev/null
  code=$?
}

is() {
  what="$1"
  shift
  if "$@"; then
    passed=$((passed + 1))
    echo "ok    $what"
  else
    failed=$((failed + 1))
    echo "FAIL  $what"
    tail -n 15 "$work/out" "$work/said" | sed 's/^/        /'
    [ -z "${STOP:-}" ] || exit 1
  fi
}
no_vm() { [ "$code" != 0 ] && ! grep -Eq '^(create|importdisk|set|start) ' "$work/qm" && [ -z "$(ls "$work/snippets")" ]; }

rm -f "$image"
offer "$version"
[ "$#" -lt 2 ] || BASE="" # the script's own address
start
is "a VM is made" eval '[ "$code" = 0 ] && grep -q "^create 120 " "$work/qm" && grep -q "^start 120$" "$work/qm"'
file="$work/snippets/proidentity-vm-120-user.yml"
is "its first start has exactly the installer of this release" eval \
  'python3 -c "
import base64, sys, yaml
files = {f[\"path\"]: f for f in yaml.safe_load(open(sys.argv[1]))[\"write_files\"]}
f = files[\"/root/proidentity-install-release.sh\"]
sys.exit(f[\"encoding\"] != \"b64\" or base64.b64decode(f[\"content\"]) != open(sys.argv[2], \"rb\").read())
" "$file" "$base/v$version/install-release.sh"'
is "and names this version" grep -q "^      VERSION=$version\$" "$file"
is "the image is there" cmp -s "$image" "$work/images/debian.qcow2"
is "with a web proxy the server has no HTTPS of its own" grep -q "^      HTTPS_PORT=0$" "$file"
start WANT_WAY=direct
is "without one it has, at the address of the VM" eval '[ "$code" = 0 ] && grep -q "^      HTTPS_PORT=443$" "$file" && grep -q "^      SERVER_HOST=127.0.0.1$" "$file" && grep -q "^      PUBLIC_URL=https:" "$file"'
cp "$file" "$work/direct.yml"
start
if [ "$#" -gt 1 ]; then
  echo "== $passed passed, $failed failed"
  [ "$failed" = 0 ]
  exit
fi

mv "$work/images/debian.qcow2" "$work/images/gone"
start
is "an image that is in order isn't loaded again" [ "$code" = 0 ]
mv "$work/images/gone" "$work/images/debian.qcow2"
printf 'an im' > "$image"
start
is "a half-loaded image is loaded again" eval '[ "$code" = 0 ] && cmp -s "$image" "$work/images/debian.qcow2"'
rm "$image"
echo "another image" > "$work/images/debian.qcow2"
start
is "an image that isn't in the list of checksums: no VM" eval '[ "$code" != 0 ] && ! grep -q "^create" "$work/qm" && [ ! -e "$image" ] && [ ! -e "$image.part" ]'
(cd "$work/images" && sha512sum debian.qcow2 > SHA512SUMS)

for c in withdrawn both-new other-system other-product wrong-signature unsigned changed; do
  case "$c" in
    unsigned) offer 0.7.91; rm "$base"/v0.7.91/*.release.sig ;;
    changed) offer 0.7.91; printf x >> "$base/v0.7.91/ProIdentity-Access-Server-0.7.91-linux-amd64.tar.gz" ;;
    *) offer 0.7.91 "$c" ;;
  esac
  start
  # The script knows no list of keys, so its own key counts.
  if [ "$c" = withdrawn ]; then is "a list of keys changes nothing here" [ "$code" = 0 ]
  else is "refused package ($c): no VM, and the reason is shown" eval 'no_vm && grep -Eq "MSG ERROR:.*(signature|signed)" "$work/said"'; fi
done
offer 0.7.91
rm "$base/v0.7.91/install-release.sh"
mkdir "$base/v0.7.90" && cp "$releases/v0.7.90/install-release.sh" "$base/v0.7.90/"
start
is "the installer comes only from the release of this script" eval 'no_vm && grep -q "Version 0.7.91 isn.t public yet" "$work/said"'
offer 0.7.91
start WANT_VERSION=0.7.38
is "a version without a signature: no VM" eval 'no_vm && grep -q "there is no version 0.7.38" "$work/said"'
mkdir -p "$work/small"
mount -t tmpfs -o size=12M tmpfs "$work/small"
start TMPDIR="$work/small"
umount "$work/small"
is "no space to unpack the package: no VM, and the reason is shown" eval 'no_vm && grep -q "MSG ERROR:.*Is the disk full" "$work/said"'
printf '#!/bin/sh\necho "something else" >&2\nexit 2\n' > "$base/v0.7.91/install-release.sh"
start
is "an installer that ends without a reason: no VM, and its last lines are shown" eval 'no_vm && tr "\n" " " < "$work/said" | grep -q "MSG ERROR:.*ended early: something else"'
is "the self-test of the script" bash "$base/v0.7.91/proidentity-vm.sh" --self-test

echo "== $passed passed, $failed failed"
[ "$failed" = 0 ]
