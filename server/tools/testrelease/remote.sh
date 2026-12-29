#!/usr/bin/env bash
# Remote management on a server with systemd, as a customer will get it:
#
#   remote.sh RELEASES OLD LAB
#
# RELEASES comes from tools/testrelease and has 0.7.90 (a normal build), 0.7.91 and 0.7.92
# (both -agents -tags remote,lab). OLD has the package of a published release before 0.7.40
# and its list of checksums. LAB is the program remote/cmd/lab. ONLY="name name" runs some
# parts, STOP=1 ends with the first failure.
#
# It needs root, systemd and apt, and changes the machine for good: only for machines that
# are set back afterwards.
set -u

releases="$(realpath "$1")"
old="$(realpath "$2")"
lab="$(realpath "$3")"
tools="$(cd "$(dirname "$0")" && pwd)"
. "$tools/machine.sh"
. "$tools/vpn.sh"
version_of_old="$(basename "$old"/ProIdentity-Access-Server-*-linux-amd64.tar.gz -linux-amd64.tar.gz)"
version_of_old="${version_of_old#ProIdentity-Access-Server-}"
said=""
name="proidentity" # of the service

offer() { publish "$releases/v$1" "$1"; }
remote() { "$opt/bin/proidentity" remote "$@"; }
status_says() {
  said="$(remote status 2>&1)"
  says "$1"
}
# until_true SECONDS COMMAND...
until_true() {
  tries="$1"
  shift
  while ! "$@"; do
    tries=$((tries - 1))
    [ "$tries" -gt 0 ] || return 1
    sleep 1
  done
}
property() { systemctl show "$1" -p "$2" --value; }
pid_of() { property "$name-$1" MainPID; }
is_active() { [ "$(property "$name-$1" ActiveState)" = active ]; }
port_inode() { ss -ulneH 'sport = :51850' | grep -o 'ino:[0-9]*'; }

# --- a VPN connection from a network of its own, and a device outside ----------------------

network() {
  ip netns add out 2>/dev/null || return 0
  ip link add out0 type veth peer name in0 netns out
  ip addr add 10.99.0.1/24 dev out0
  ip link set out0 up
  ip -n out addr add 10.99.0.2/24 dev in0
  ip -n out link set in0 up
  ip -n out link set lo up
}

# vpn_up: a session of the admin, with real packets. A new start of the server ends it, as
# always.
vpn_up() {
  ip -n out link del vpn0 2>/dev/null
  admin="$(admin_token)"
  server="$(as "$admin" GET /admin/servers | jq -r '.[0].id // empty')"
  [ -n "$server" ] || server="$(as "$admin" POST /admin/servers '{"name":"one","endpoint":"10.99.0.1","port":51820,"interface_name":"wg0","subnet":"10.8.0.0/24"}' | jq -r .id)"
  answer="$(session "$admin" "$server" "$work/vpn.key")"
  session_id="$(echo "$answer" | jq -r .session_id)"
  echo "$answer" | jq -r .wg_config > "$work/vpn.conf"
  sed -n '/^\[Peer\]/,$p' "$work/vpn.conf" > "$work/vpn.peer"
  ip -n out link add vpn0 type wireguard
  ip netns exec out wg setconf vpn0 "$work/vpn.peer"
  ip netns exec out wg set vpn0 private-key "$work/vpn.key"
  ip -n out addr add "$(sed -n 's/^Address = //p' "$work/vpn.conf")" dev vpn0
  ip -n out link set vpn0 up
  ip -n out route add 10.8.0.0/24 dev vpn0
  until_true 10 ip netns exec out ping -c 1 -W 1 -q 10.8.0.1 >/dev/null
}

# vpn_watch ... vpn_unbroken: ten pings a second in between, and none may be lost.
vpn_watch() {
  (while :; do as "$admin" POST "/sessions/$session_id/keepalive" >/dev/null 2>&1; sleep 20; done) &
  keeper=$!
  ip netns exec out ping -i 0.1 -q 10.8.0.1 > "$work/ping" 2>&1 &
  pinger=$!
  server_pid="$(property "$name" MainPID)"
}
vpn_unbroken() {
  sleep 1
  kill "$keeper"
  kill -INT "$(pgrep -f 'ping -i 0.1 -q 10.8.0.1' | tail -n 1)"
  wait "$pinger" 2>/dev/null
  said="$(cat "$work/ping")"
  says " 0% packet loss" && [ "$(property "$name" MainPID)" = "$server_pid" ]
}

# device SECONDS: a device outside, in the background.
device() {
  ip netns exec out "$lab" device -settings "$work/device.json" -server 10.99.0.1:51850 -for "$1s" > "$work/device" 2>&1 &
  device=$!
}
device_ends_connected() {
  wait "$device"
  code=$?
  said="$(cat "$work/device")"
  [ "$code" = 0 ] || said="$said
$(remote status 2>&1)"
  [ "$code" = 0 ]
}
# short_silence: it noticed nothing, or only for a moment.
short_silence() { device_ends_connected && says "longest silence ([0-9.]+ms|[0-3][.0-9]*s),"; }
connects() {
  device "${1:-6}"
  device_ends_connected
}

switch_on() {
  until_true 20 remote status >/dev/null 2>&1 # it needs a moment after a start of the server
  if ! remote lab on "${1:-10.99.0.1}" 1 > "$work/device.json" 2>&1; then
    said="$(cat "$work/device.json")"
    return 1
  fi
}

load_scripts_from() {
  scripts="$base/v$1"
  chown -R root:root "$base"
}

# clean takes away every trace of an earlier part.
clean() {
  systemctl disable --now proidentity-relay proidentity-tunnel proidentity >/dev/null 2>&1
  rm -rf /etc/systemd/system/proidentity-*.service* /etc/systemd/system/proidentity.service.d /var/lib/proidentity /run/proidentity /etc/proidentity-remote.json
  systemctl daemon-reload
  systemctl reset-failed 2>/dev/null
  userdel proidentity-relay 2>/dev/null
  userdel proidentity-tunnel 2>/dev/null
  for i in wg0 wg1; do ip link del $i 2>/dev/null; done
  for t in iptables ip6tables; do
    $t -F
    $t -X
    $t -t nat -F
  done
  no_server
}

# fresh VERSION: a new server.
fresh() {
  clean
  offer "$1"
  local_base
  load_scripts_from "$1"
  run sh "$scripts/install-release.sh" "$repo" "$1"
  database
  systemctl restart proidentity
  answers
}

# --- the parts -----------------------------------------------------------------------------

# The updaters that customers have, unchanged.
part_updates() {
  clean
  github
  old_server "$old" old
  network
  offer 0.7.91
  updated "update of $version_of_old with its own updater" 0.7.91 "Updated ProIdentity Access server to 0.7.91" "$opt/update-release.sh"
  is "nothing of it is switched on" eval 'status_says "^Remote management: off" && [ ! -e /etc/systemd/system/proidentity-relay.service ] && ! id proidentity-relay 2>/dev/null'
  is "a VPN connection works" vpn_up

  fresh 0.7.90
  is "a normal build doesn't know the words" eval '! "$opt/bin/proidentity" relay --supported 2>/dev/null && ! "$opt/bin/proidentity" remote status 2>/dev/null'
  offer 0.7.91
  updated "update with the updater of the last release" 0.7.91 "The signature is good" "$opt/update-release.sh"
  is "it also brings the folder agents" [ "$(ls "$opt/agents")" = "$(tar -tzf "$releases"/v0.7.91/ProIdentity-Access-Server-0.7.91-linux-amd64.tar.gz | sed -n 's|^\./agents/\(.\)|\1|p' | sort)" ]
  is "nothing of it is switched on" status_says "^Remote management: off"
  is "it can be switched on" switch_on
  is "a device outside reaches the relay" connects
}

# The VPN goes on whatever happens to relay and tunnel.
part_vpn_first() {
  fresh 0.7.91
  network
  if ! vpn_up; then
    fail "a VPN connection" "none"
    return
  fi
  vpn_watch
  is "on" switch_on
  is "status says on" status_says "on +Relay: +running.*ports: tcp 10.8.0.1:7443, tcp 10.99.0.1:7443 +Tunnel: running.*udp \[::\]:51850"
  is "a device outside reaches the relay" connects
  for part in relay tunnel; do
    before="$(pid_of $part)"
    kill -9 "$before"
    is "the $part comes back after a crash" until_true 15 eval 'is_active $part && [ "$(pid_of $part)" != "$before" ] && [ "$(pid_of $part)" != 0 ]'
    systemctl restart "$name-$part"
  done
  is "after crashes and restarts a device reaches the relay" until_true 5 connects
  is "off" eval 'remote off >/dev/null && status_says "switched off"'
  is "no VPN packet was lost, and the server is still the same process" vpn_unbroken
  is "off is remembered, and the next start removes the units" eval 'systemctl restart proidentity && answers && until_true 10 [ ! -e /etc/systemd/system/proidentity-tunnel.service ] && status_says "switched off" && [ "$(systemctl list-units --all --no-legend "proidentity-*" | wc -l)" = 0 ]'
  is "and on again" eval 'switch_on && connects'
  vpn_up
  vpn_watch
  remote lab panic >/dev/null
  is "a panic pauses it and names the reason" until_true 5 status_says "paused +an error in the program .*asked for by the lab.*Restart the service proidentity"
  is "a panic: no VPN packet was lost, and the server is still the same process" vpn_unbroken
}

# Both are locked: users, rights, open files.
part_isolation() {
  fresh 0.7.91
  network
  switch_on
  for part in relay tunnel; do
    pid="$(pid_of $part)"
    is "$part: its own user" [ "$(awk '/^Uid/{print $2}' "/proc/$pid/status")" = "$(id -u "proidentity-$part")" ]
    is "$part: no rights, locked" eval 'grep -q "^CapEff:.0000000000000000" /proc/$pid/status && grep -q "^Seccomp:.2" /proc/$pid/status && grep -q "^NoNewPrivs:.1" /proc/$pid/status'
    is "$part: only sockets are open, its output, and what Go needs" [ -z "$(for f in "/proc/$pid/fd/"*; do readlink "$f"; done | grep -v '^socket:\|^/dev/null\|^anon_inode:\|^pipe:\|^/sys/fs/cgroup/.*/cpu.max$')" ]
    is "$part: ends before the database and the server when memory runs out" [ "$(cat "/proc/$pid/oom_score_adj")" = 800 ]
  done
  is "nobody can sign in as one of them" eval 'getent passwd proidentity-relay | grep -q nologin && [ "$(id -nG proidentity-relay)" = proidentity-relay ] && passwd -S proidentity-relay | grep -q "relay L"'
  said="$(su -s /bin/sh nobody -c "$opt/bin/proidentity remote status" 2>&1)"
  is "somebody else gets no answer" says "Only root may use it"
  is "that is in the log" eval 'journalctl -u proidentity --no-pager | grep -q "user $(id -u nobody) was refused"'
}

# The server starts again while a device is connected, and then an update comes.
part_control_restarts() {
  fresh 0.7.91
  network
  switch_on
  device 25
  sleep 5
  before="$(port_inode)"
  now="$(date +%s)"
  systemctl restart proidentity
  answers
  sleep 3
  is "the tunnel's port is still the same" [ "$(port_inode)" = "$before" ]
  is "a device doesn't notice a start of the server" eval 'short_silence && says " 0 new sockets"'
  is "no address in use" eval '! journalctl -u proidentity --no-pager --since "@$now" | grep -q "already in use"'

  device 45
  sleep 3
  offer 0.7.92
  updated "an update while a device is connected" 0.7.92 "The signature is good" "$opt/update-release.sh"
  sleep 12
  for part in relay tunnel; do
    is "$part runs the new program, after one start" eval '[ "$(readlink /proc/$(pid_of $part)/exe)" = "$opt/bin/proidentity" ] && [ "$(property $name-$part NRestarts)" = 1 ]'
  done
  is "the port is still the same" [ "$(port_inode)" = "$before" ]
  is "the device comes back by itself" device_ends_connected
  is "status is fine" remote status
}

# An older version is installed again.
part_older_version() {
  fresh 0.7.91
  network
  switch_on
  cp "$work/device.json" "$work/device.before"
  offer 0.7.90
  load_scripts_from 0.7.90
  run sh "$scripts/install-release.sh" "$repo" 0.7.90
  systemctl restart proidentity
  is "the older server runs" answers
  is "a VPN connection works" vpn_up
  now="$(date +%s)"
  systemctl restart proidentity-relay proidentity-tunnel
  sleep 8
  for part in relay tunnel; do
    is "$part is skipped, without an error and without trying again" eval '[ "$(property $name-$part ActiveState)" = inactive ] && [ "$(property $name-$part NRestarts)" = 0 ] && [ "$(journalctl -u $name-$part --no-pager --since "@$now" | grep -c "Skipped due to .exec-condition")" = 1 ]'
  done
  offer 0.7.91
  updated "the newer version again" 0.7.91 "The signature is good" "$opt/update-release.sh"
  is "it goes on by itself" until_true 20 remote status
  is "with the device from before" connects
}

# A program that stays the old one after a new start.
part_old_program_stays() {
  fresh 0.7.91
  network
  cp "$opt/bin/proidentity" "$work/older"
  printf '\0' >> "$work/older" # another file
  switch_on
  mkdir -p /etc/systemd/system/proidentity-relay.service.d
  chmod 755 "$work"
  printf '[Service]\nExecStart=\nExecStart=%s relay /run/proidentity\n' "$work/older" > /etc/systemd/system/proidentity-relay.service.d/old.conf
  systemctl daemon-reload
  systemctl restart proidentity-relay
  is "a pause with the reason" until_true 20 status_says "paused +the relay still runs another version of the program after a new start"
  sleep 15
  is "no endless starts" [ "$(property proidentity-relay NRestarts)" = 1 ]
  is "all ports are closed" [ -z "$(ss -lntuH | grep -E ':(7443|51850) ')" ]
  rm -r /etc/systemd/system/proidentity-relay.service.d
  systemctl daemon-reload
  systemctl restart proidentity-relay
  is "with the right program it goes on" until_true 10 remote status
  is "and a device connects" connects
}

part_addresses() {
  fresh 0.7.91
  network
  is "one address isn't there: the others work" eval 'switch_on 10.99.0.1,10.98.0.1; connects && ss -lntH | grep -q "10.99.0.1:7443"'
  is "status names it" status_says "Can.t open tcp 10.98.0.1:7443: cannot assign requested address"
  ip addr add 10.98.0.1/24 dev out0
  is "it comes by itself" until_true 15 eval 'ss -lntH | grep -q "10.98.0.1:7443"'
  is "then status is fine" remote status
  vpn_up
  is "a new VPN server gets its port without a start" until_true 15 eval 'ss -lntH | grep -q "10.8.0.1:7443"'
  ip addr del 10.98.0.1/24 dev out0
}

# hacked HOW PART...: from now on the lab's program runs in place of these.
hacked() {
  how="$1"
  shift
  install -m 0755 "$lab" /usr/local/bin/pi-lab
  for part in "$@"; do
    mkdir -p "/etc/systemd/system/proidentity-$part.service.d"
    printf '[Service]\nEnvironment=LAB_AS=%s LAB_THEN=%s\nExecStart=\nExecStart=/usr/local/bin/pi-lab spoiled %s /run/proidentity\n' \
      "$opt/bin/proidentity" "$how" "$part" > "/etc/systemd/system/proidentity-$part.service.d/lab.conf"
  done
  systemctl daemon-reload
  systemctl restart "${@/#/proidentity-}"
}
right_again() {
  rm -rf /etc/systemd/system/proidentity-{relay,tunnel}.service.d
  systemctl daemon-reload
}

# A hacked relay and a hacked tunnel: they make their ports deaf and end.
part_spoiled() {
  fresh 0.7.91
  network
  switch_on
  for how in crash wait; do
    hacked $how relay tunnel
    sleep 4
    device 45
    right_again
    if [ "$how" = wait ]; then
      # An update: both are asked to start again, and they spoil their ports first.
      offer 0.7.92
      run "$opt/update-release.sh"
      is "the update" [ "$code" = 0 ]
    fi
    is "deaf ports, then a ${how/wait/planned start}: the device comes back by itself" device_ends_connected
    is "deaf ports, then a ${how/wait/planned start}: they really were" eval 'journalctl -u proidentity-tunnel --no-pager | grep -q "spoiled udp"'
    is "deaf ports, then a ${how/wait/planned start}: the private port answers" eval 'timeout 5 openssl s_client -connect 10.99.0.1:7443 </dev/null 2>&1 | grep -q CONNECTED'
  done
}

# Whatever is wrong, the VPN server starts.
part_failures() {
  for wrong in useradd foreign-account full-disk; do
    fresh 0.7.91
    network
    case $wrong in
      useradd)
        mv /usr/sbin/useradd /usr/sbin/useradd.away
        printf '#!/bin/sh\necho "no more numbers" >&2\nexit 4\n' > /usr/sbin/useradd
        chmod 755 /usr/sbin/useradd
        reason="no more numbers"
        ;;
      foreign-account)
        useradd -m -s /bin/bash proidentity-relay
        reason="an account proidentity-relay that this installation hasn.t made"
        ;;
      full-disk)
        mkdir -p /var/lib/proidentity/remote
        mount -t tmpfs -o size=16k,mode=700 tmpfs /var/lib/proidentity/remote
        dd if=/dev/zero of=/var/lib/proidentity/remote/fill bs=1k count=100 2>/dev/null
        reason="no space left on device"
        ;;
    esac
    is "$wrong: switching on stops and says why" eval '! switch_on && says "$reason"'
    systemctl restart proidentity
    is "$wrong: the server starts" answers
    is "$wrong: a VPN connection works" vpn_up
    case $wrong in
      useradd) mv /usr/sbin/useradd.away /usr/sbin/useradd ;;
      foreign-account) userdel -r proidentity-relay 2>/dev/null ;;
      full-disk) umount /var/lib/proidentity/remote ;;
    esac
    is "$wrong: afterwards it can be switched on" eval 'switch_on && connects'
  done

  # An account that was changed after it was made, and then a start.
  usermod -aG sudo proidentity-tunnel
  systemctl restart proidentity
  is "an account got another group: the server starts, remote management pauses" eval 'answers && until_true 10 status_says "paused +the account proidentity-tunnel was changed: it is in the group sudo"'
  gpasswd -d proidentity-tunnel sudo >/dev/null

  # Not as a service: started by hand, in the shell of a person.
  systemctl stop proidentity
  mapfile -t settings < <(grep '^[A-Z]' "$etc/proidentity.env")
  (cd "$opt" && exec env "${settings[@]}" "$opt/bin/proidentity" "$etc/config.yaml") > "$work/byhand" 2>&1 &
  byhand=$!
  is "started by hand: the server runs" answers
  is "started by hand: it says why it can't be used" until_true 5 grep -q "remote management is paused: .*\(wasn't started as a service\|doesn't take this server\)" "$work/byhand"
  kill "$byhand"
  wait "$byhand" 2>/dev/null
  systemctl start proidentity
}

# An older install with another name.
part_another_name() {
  fresh 0.7.91
  network
  systemctl disable --now proidentity >/dev/null 2>&1
  rm -rf /opt/wg-manager /var/lib/wg-manager /run/wg-manager
  cp -a "$opt" /opt/wg-manager
  cp "$etc/config.yaml" "$etc/storage.key" /opt/wg-manager/
  rm -f /etc/proidentity-remote.json
  sed 's|/opt/proidentity|/opt/wg-manager|g; s|/etc/proidentity/config.yaml|/opt/wg-manager/config.yaml|' /etc/systemd/system/proidentity.service > /etc/systemd/system/wg-manager.service
  systemctl daemon-reload
  systemctl enable --now wg-manager >/dev/null 2>&1
  name=wg-manager
  answers
  is "wg-manager: commands find the server" status_says "^Remote management: off"
  is "wg-manager: on" switch_on
  is "wg-manager: units, folders and accounts" eval 'is_active relay && is_active tunnel && [ -S /run/wg-manager/control.sock ] && [ -f /var/lib/wg-manager/remote/accounts ] && [ ! -e /etc/systemd/system/proidentity-relay.service ]'
  is "wg-manager: a device reaches the relay" connects
  rm -f "$work/ssh" "$work/ssh.pub"
  ssh-keygen -q -t ed25519 -N '' -f "$work/ssh"
  mkdir -p /root/.ssh
  cat "$work/ssh.pub" >> /root/.ssh/authorized_keys
  said="$(ssh -i "$work/ssh" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1 /opt/wg-manager/bin/proidentity remote status 2>&1)"
  is "wg-manager: status over SSH" says "Remote management: on"
  rm -f "$work/cron"
  echo "* * * * * root /opt/wg-manager/bin/proidentity remote status > $work/cron 2>&1" > /etc/cron.d/pi-test
  is "wg-manager: status from cron" until_true 75 grep -qs "Remote management: on" "$work/cron"
  echo "* * * * * root /opt/wg-manager/bin/proidentity remote off > $work/cron 2>&1" > /etc/cron.d/pi-test
  is "wg-manager: off from cron" until_true 75 grep -qs "Remote management is off" "$work/cron"
  rm /etc/cron.d/pi-test
  # Two servers on one machine: the command doesn't guess.
  jq '.other = ."wg-manager"' /etc/proidentity-remote.json > "$work/two" && cp "$work/two" /etc/proidentity-remote.json
  said="$(remote status 2>&1)"
  is "two servers: which one?" says "several servers. Choose one with --service: other, wg-manager"
  is "two servers: --service" eval 'said="$(/opt/wg-manager/bin/proidentity remote --service wg-manager status)"; says "switched off"'
  systemctl disable --now wg-manager wg-manager-relay wg-manager-tunnel >/dev/null 2>&1
  rm -rf /opt/wg-manager /etc/systemd/system/wg-manager*.service
  systemctl daemon-reload
  name=proidentity
}

# The device's network changes while it is connected: another address, and another VPN that
# takes all traffic, on and off again. Its connection stays the same.
part_changing_network() {
  fresh 0.7.91
  network
  ip addr add 10.97.0.1/32 dev lo
  address() { # the device's own
    ip -n out -4 addr flush dev in0
    ip -n out addr add "$1/24" dev in0
    ip -n out route replace default via 10.99.0.1
  }
  address 10.99.0.2
  switch_on
  ip link add other0 type wireguard
  ip addr add 10.50.0.1/24 dev other0
  (umask 077 && wg genkey > "$work/other.host" && wg genkey > "$work/other.out")
  wg set other0 listen-port 51999 private-key "$work/other.host" peer "$(wg pubkey < "$work/other.out")" allowed-ips 10.50.0.2/32
  ip link set other0 up
  ip -n out link add other0 type wireguard
  ip -n out addr add 10.50.0.2/24 dev other0
  ip netns exec out wg set other0 private-key "$work/other.out" peer "$(wg pubkey < "$work/other.host")" allowed-ips 0.0.0.0/0 endpoint 10.99.0.1:51999
  ip netns exec out "$lab" device -settings "$work/device.json" -server 10.97.0.1:51850 -for 40s > "$work/device" 2>&1 &
  device=$!
  sleep 5
  ip -n out link set other0 up
  ip -n out route replace 10.97.0.1/32 dev other0
  sleep 8
  is "another VPN takes all traffic: the tunnel goes through it" [ "$(wg show other0 transfer | awk '{print ($2 > 1000)}')" = 1 ]
  ip -n out link del other0
  sleep 8
  address 10.99.0.3
  is "another VPN on and off, and a new address: it comes back by itself" device_ends_connected
  silence="$(printf '%s' "$said" | sed -n 's/.*longest silence \([^,]*\),.*/\1/p')"
  echo "      longest silence: $silence"
  address 10.99.0.2
  ip link del other0
  ip addr del 10.97.0.1/32 dev lo
}

# A hacked relay that fills its memory. The rule is about a machine with 2 GB.
part_memory() {
  fresh 0.7.91
  network
  vpn_up
  switch_on
  vpn_watch
  hacked memory relay
  limit="$(property proidentity-relay MemoryMax)"
  is "a relay that fills its memory is ended by the kernel" until_true 60 eval '[ "$(journalctl -k -b --no-pager | grep -c "Memory cgroup out of memory.*pi-lab")" -gt 0 ]'
  is "at a quarter of the machine's memory, at most 1 GB ($((limit >> 20)) MB)" eval '[ "$limit" -le 1073741824 ] && [ "$limit" -le "$(awk "/MemTotal/{print int(\$2*256)}" /proc/meminfo)" ]'
  sleep 20 # several times
  is "no VPN packet was lost, and the server is still the same process" vpn_unbroken
  is "database and server run" eval 'answers && systemctl is-active -q mariadb && [ "$(property mariadb NRestarts)" = 0 ]'
  right_again
  is "with the real relay it goes on" until_true 5 connects
}

# K19 on a machine without any VPN. It is the first part: the rules that hold back relay and tunnel stay until the next restart of the machine.
part_behaviour() {
  fresh 0.7.90
  run bash "$tools/behaviour.sh"
  is "the firewall of a normal build is the one of the last release" [ "$code" = 0 ]
  fresh 0.7.90
  iptables -t mangle -A FORWARD -j ACCEPT
  run bash "$tools/behaviour.sh"
  is "another rule is noticed" eval '[ "$code" != 0 ] && says "mangle -A FORWARD -j ACCEPT"'
  iptables -t mangle -D FORWARD -j ACCEPT
}

prepare_machine
apt-get -o DPkg::Lock::Timeout=300 install -y -qq wireguard-tools iproute2 iputils-ping jq netcat-openbsd openssh-server cron sudo >/dev/null 2>&1 || exit 1
echo "== $(. /etc/os-release; echo "$PRETTY_NAME"), $(systemctl --version | head -n 1), $(($(awk '/MemTotal/{print $2}' /proc/meminfo) >> 10)) MB"
for part in ${ONLY:-behaviour updates vpn_first isolation control_restarts older_version old_program_stays addresses changing_network spoiled failures another_name memory}; do
  echo "-- $part"
  "part_$part"
done
echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
