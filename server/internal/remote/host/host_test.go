//go:build linux

package host

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	check(t, os.MkdirAll(filepath.Dir(path), 0o755))
	check(t, os.WriteFile(path, []byte(text), 0o644))
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	check(t, err)
	return string(b)
}

// What is in /proc/self/cgroup of a service, and of commands of a person or of cron.
func TestUnitIn(t *testing.T) {
	for groups, want := range map[string]string{
		"0::/system.slice/proidentity.service\n":                                              "proidentity",
		"0::/system.slice/wg-manager.service\n":                                               "wg-manager",
		"12:cpu:/\n1:name=systemd:/system.slice/wg-manager.service\n0::/\n":                   "wg-manager",
		"0::/lxc.payload.110/system.slice/proidentity.service/child\n":                        "proidentity",
		"0::/user.slice/user-0.slice/session-5.scope\n":                                       "",
		"0::/system.slice/docker-0123.scope\n":                                                "",
		"0::/\n":                                                                              "",
		"3:memory:/system.slice/other.service\n0::/user.slice/user-0.slice/session-5.scope\n": "",
		"0::/user.slice/user-0.slice/user@0.service/app.slice/proidentity.service\n":          "proidentity",
	} {
		if got := unitIn(groups); got != want {
			t.Errorf("%q: %q, not %q", groups, got, want)
		}
	}
}

func testHost(t *testing.T) Host {
	dir := t.TempDir()
	check(t, os.Chmod(dir, 0o755))
	write(t, filepath.Join(dir, "etc/passwd"), "root:x:0:0:root:/root:/bin/bash\nproidentity:x:1000:1000::/home/proidentity:/bin/bash\n")
	write(t, filepath.Join(dir, "etc/group"), "root:x:0:\nsudo:x:27:proidentity\n")
	return Host{Service: "wg-manager", Program: "/opt/wg-manager/bin/proidentity", Settings: "/opt/wg-manager/config.yaml",
		State: filepath.Join(dir, "lib/wg-manager/remote"), Run: "/run/wg-manager", etc: filepath.Join(dir, "etc")}
}

func TestUnits(t *testing.T) {
	h := testHost(t)
	files := map[string]string{"relay": h.unitFile(parts[0]), "tunnel": h.unitFile(parts[1])}
	check(t, os.MkdirAll(filepath.Dir(files["relay"]), 0o755))
	changed, err := h.writeUnits(16 << 30)
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	if got, want := read(t, files["relay"]), `# Written by ProIdentity Access. Changes are overwritten at the next start of wg-manager.service.
[Unit]
Description=ProIdentity Access relay
StartLimitIntervalSec=0
[Service]
ExecCondition="/opt/wg-manager/bin/proidentity" relay --supported
ExecStart="/opt/wg-manager/bin/proidentity" relay "/run/wg-manager"
User=proidentity-relay
Group=proidentity-relay
Restart=on-failure
RestartForceExitStatus=0 SIGHUP SIGINT SIGTERM SIGPIPE
RestartSec=5
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
MemoryMax=1073741824
OOMScoreAdjust=800
LimitNOFILE=16384
[Install]
WantedBy=multi-user.target
`; got != want {
		t.Errorf("%s", got)
	}
	if got := read(t, files["tunnel"]); !strings.Contains(got, "MemoryMax=805306368\n") || !strings.Contains(got, "User=proidentity-tunnel\n") || !strings.Contains(got, `proidentity" tunnel "/run`) {
		t.Errorf("%s", got)
	}
	if changed, err := h.writeUnits(16 << 30); err != nil || changed {
		t.Error("written again without a reason:", changed, err)
	}
	// A small machine: at most a quarter of its memory for each.
	if changed, err := h.writeUnits(2 << 30); err != nil || !changed || !strings.Contains(read(t, files["relay"]), "MemoryMax=536870912\n") {
		t.Error(changed, err)
	}
	// Somebody has changed ours: written again. A file of somebody else stays.
	write(t, files["relay"], read(t, files["relay"])+"# mine\n")
	if changed, err := h.writeUnits(2 << 30); err != nil || !changed || strings.Contains(read(t, files["relay"]), "mine") {
		t.Error(changed, err)
	}
	write(t, files["relay"], "[Service]\nExecStart=/bin/true\n")
	if _, err := h.writeUnits(2 << 30); err == nil || !strings.HasPrefix(read(t, files["relay"]), "[Service]") {
		t.Error("somebody else's unit was replaced:", err)
	}
	if got := quote(`/opt/a b%c"d`); got != `"/opt/a b%%c\"d"` {
		t.Error(got)
	}
	if got, err := memoryIn("MemTotal:        2030592 kB\nMemFree: 1 kB\n"); err != nil || got != 2030592<<10 {
		t.Error(got, err)
	}
	if _, err := memoryIn("MemFree: 1 kB\n"); err == nil {
		t.Error("no memory at all")
	}
}

// fakeUseradd writes into the passwd of the test what the real one would.
func fakeUseradd(t *testing.T, h Host, line string) (calls string) {
	t.Helper()
	bin := t.TempDir()
	calls = filepath.Join(bin, "calls")
	script := "#!/bin/sh\necho \"$@\" >> " + calls + "\nfor name; do :; done\n" + line + "\n"
	check(t, os.WriteFile(filepath.Join(bin, "useradd"), []byte(script), 0o755))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return calls
}

func needRoot(t *testing.T) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
}

func TestAccounts(t *testing.T) {
	needRoot(t)
	defer func(before string) { booted = before }(booted)
	booted = "/"
	good := func(h Host) string {
		// An end right after useradd must not leave an account that nobody takes for ours.
		return `grep -q "$name" ` + h.State + `/accounts || { echo "$name isn't noted" >&2; exit 1; }
n=$(wc -l < ` + h.etc + `/passwd); echo "$name:x:$((900+n)):$((900+n))::/nonexistent:/usr/sbin/nologin" >> ` + h.etc + `/passwd; echo "$name:x:$((900+n)):" >> ` + h.etc + `/group`
	}

	h := testHost(t)
	calls := fakeUseradd(t, h, good(h))
	a, err := h.Prepare()
	if err != nil || a[RelayUser] != 902 || a[TunnelUser] != 903 || len(a) != 2 {
		t.Fatal(a, err)
	}
	if got := read(t, calls); !strings.HasPrefix(got, "--system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin proidentity-relay\n") {
		t.Error(got)
	}
	if i, err := os.Stat(h.State); err != nil || i.Mode().Perm() != 0o700 {
		t.Error("others can look into the state folder:", i.Mode(), err)
	}
	if again, err := h.Prepare(); err != nil || again[RelayUser] != 902 || strings.Count(read(t, calls), "\n") != 2 {
		t.Error("the second time:", again, err)
	}
	// An end between the note and useradd, and one right after useradd.
	check(t, writeAccounts(filepath.Join(h.State, "accounts"), Accounts{RelayUser: 0, TunnelUser: 0}))
	if again, err := h.Prepare(); err != nil || again[TunnelUser] != 903 {
		t.Error("after an end in between:", again, err)
	}

	passwd, group := read(t, h.etc+"/passwd"), read(t, h.etc+"/group")
	for what, change := range map[string]func(){
		"another number": func() { write(t, h.etc+"/passwd", strings.Replace(passwd, "relay:x:902", "relay:x:904", 1)) },
		"a normal number": func() {
			write(t, h.etc+"/passwd", strings.Replace(passwd, "relay:x:902", "relay:x:1902", 1))
			writeAccounts(filepath.Join(h.State, "accounts"), Accounts{RelayUser: 1902, TunnelUser: 903})
		},
		"root's number": func() {
			write(t, h.etc+"/passwd", strings.Replace(passwd, "relay:x:902", "relay:x:0", 1))
			writeAccounts(filepath.Join(h.State, "accounts"), Accounts{RelayUser: 0, TunnelUser: 903})
		},
		"a shell": func() { write(t, h.etc+"/passwd", strings.Replace(passwd, "/usr/sbin/nologin", "/bin/sh", 1)) },
		"a member of sudo": func() {
			write(t, h.etc+"/group", strings.Replace(group, "sudo:x:27:proidentity", "sudo:x:27:a,proidentity-relay", 1))
		},
		"the group sudo by number": func() { write(t, h.etc+"/passwd", strings.Replace(passwd, "relay:x:902:902", "relay:x:902:27", 1)) },
	} {
		check(t, writeAccounts(filepath.Join(h.State, "accounts"), Accounts{RelayUser: 902, TunnelUser: 903}))
		change()
		if _, err := h.Prepare(); err == nil || !strings.Contains(err.Error(), RelayUser) {
			t.Errorf("%s: %v", what, err)
		}
		write(t, h.etc+"/passwd", passwd)
		write(t, h.etc+"/group", group)
	}

	// Accounts with our names that we haven't made.
	h = testHost(t)
	calls = fakeUseradd(t, h, good(h))
	write(t, h.etc+"/passwd", passwd)
	write(t, h.etc+"/group", group)
	if _, err := h.Prepare(); err == nil || !strings.Contains(err.Error(), "hasn't made") {
		t.Error(err)
	}
	if _, err := os.Stat(calls); err == nil {
		t.Error("useradd was called")
	}
	// useradd fails.
	h = testHost(t)
	fakeUseradd(t, h, "echo no more numbers >&2; exit 4")
	if _, err := h.Prepare(); err == nil || !strings.Contains(err.Error(), "no more numbers") {
		t.Error(err)
	}
	// No systemd, and not our image.
	booted = "/not/there"
	if _, err := testHost(t).Prepare(); err == nil || !strings.Contains(err.Error(), "systemd") {
		t.Error(err)
	}
	// Our image.
	h = testHost(t)
	h.Containers = true
	if a, err := h.Prepare(); err != nil || a[RelayUser] != 64102 || a[TunnelUser] != 64103 {
		t.Error(a, err)
	}
	write(t, h.etc+"/passwd", "proidentity-relay:x:64102:64102::/nonexistent:/usr/sbin/nologin\nproidentity-tunnel:x:64103:64103::/nonexistent:/usr/sbin/nologin\n")
	if a, err := h.accounts(); err != nil || !a.fixed() {
		t.Error(a, err)
	}
	if (Accounts{RelayUser: 64102}).fixed() || (Accounts{}).fixed() {
		t.Error("not our image")
	}
}

func TestFolders(t *testing.T) {
	needRoot(t)
	dir := t.TempDir()
	h := Host{Run: filepath.Join(dir, "run")}
	check(t, h.PrepareRun())
	check(t, h.PrepareRun())
	check(t, h.PrepareRelay(902))
	check(t, h.PrepareRelay(903)) // another number, for example after the accounts were made anew
	i, err := os.Stat(filepath.Join(h.Run, "relay"))
	check(t, err)
	if s := i.Sys().(*syscall.Stat_t); s.Uid != 903 || i.Mode().Perm() != 0o755 {
		t.Error(s.Uid, i.Mode())
	}
	// Somebody else could put his own control.sock into these.
	for what, change := range map[string]func() error{
		"another owner":       func() error { return os.Chown(h.Run, 1000, 1000) },
		"writable for others": func() error { return os.Chmod(h.Run, 0o777) },
		"a link":              func() error { os.Rename(h.Run, h.Run+"2"); return os.Symlink(h.Run+"2", h.Run) },
	} {
		check(t, os.RemoveAll(h.Run))
		check(t, h.PrepareRun())
		check(t, change())
		if err := h.PrepareRun(); err == nil {
			t.Error(what)
		}
	}
}

func TestServers(t *testing.T) {
	h := testHost(t)
	list, err := Servers(h.ServersFile())
	if err != nil || len(list) != 0 {
		t.Fatal(list, err)
	}
	if _, err := Choose(list, ""); err == nil || !strings.Contains(err.Error(), "isn't switched on") {
		t.Error(err)
	}
	check(t, h.WriteServer())
	list, err = Servers(h.ServersFile())
	check(t, err)
	if got, err := Choose(list, ""); err != nil || got.Service != "wg-manager" || got.Run != "/run/wg-manager" || got.Settings != h.Settings || got.Program != h.Program || got.State != h.State {
		t.Error(got, err)
	}
	other := h
	other.Service, other.Run = "proidentity", "/run/proidentity"
	check(t, other.WriteServer())
	list, err = Servers(h.ServersFile())
	check(t, err)
	if _, err := Choose(list, ""); err == nil || !strings.Contains(err.Error(), "--service: proidentity, wg-manager") {
		t.Error("several servers:", err)
	}
	if got, err := Choose(list, "proidentity"); err != nil || got.Run != "/run/proidentity" {
		t.Error(got, err)
	}
	if _, err := Choose(list, "x"); err == nil {
		t.Error("a server that isn't there")
	}
	i, err := os.Stat(h.ServersFile())
	check(t, err)
	if i.Mode().Perm() != 0o644 {
		t.Error(i.Mode())
	}
	write(t, h.ServersFile(), "{")
	check(t, h.WriteServer())
	if list, err := Servers(h.ServersFile()); err != nil || len(list) != 1 {
		t.Error("after a damaged file:", list, err)
	}
}

// The place where a file is written is full: the old one stays whole.
func TestWriteLeavesNothingHalf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	check(t, Write(path, []byte("old"), 0o600))
	i, err := os.Stat(path)
	check(t, err)
	if i.Mode().Perm() != 0o600 {
		t.Error(i.Mode())
	}
	if err := Write(filepath.Join(path, "y"), []byte("new"), 0o600); err == nil {
		t.Error("into a file")
	}
	check(t, Write(path, []byte("new"), 0o600))
	if got := read(t, path); got != "new" {
		t.Error(got)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".*")); len(left) != 0 {
		t.Error(left)
	}
}
