package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func file(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

// value returns what stands behind name in a build script.
func value(t *testing.T, script, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^` + name + `=(\S+)$`).FindStringSubmatch(script)
	if m == nil {
		t.Fatalf("the script has no %s", name)
	}
	return m[1]
}

// The licences ask for the right source, so a new version needs new notices too.
func TestNoticesNameTheProgramsWeShip(t *testing.T) {
	mac, windows := file(t, "tools/build-openvpn-macos.sh"), file(t, "tools/fetch-openvpn.ps1")
	byHand, _, _ := strings.Cut(file(t, noticesFile), marker)
	pinned := func(pattern string) string {
		t.Helper()
		m := regexp.MustCompile(pattern).FindStringSubmatch(windows)
		if m == nil {
			t.Fatalf("fetch-openvpn.ps1 has no %s", pattern)
		}
		return m[1]
	}
	openvpn := value(t, mac, "OPENVPN_VERSION")
	msi := pinned(`releases/(OpenVPN-[\w.-]+\.msi)"`)
	if !strings.HasPrefix(msi, "OpenVPN-"+openvpn+"-") {
		t.Errorf("Windows gets %s, the Mac OpenVPN %s", msi, openvpn)
	}
	for _, want := range []string{
		"\nOpenVPN " + openvpn + "\n",
		"https://swupdate.openvpn.org/community/releases/" + msi + "\n",
		"https://swupdate.openvpn.org/community/releases/openvpn-" + openvpn + ".tar.gz\n",
		"https://github.com/OpenVPN/openvpn/tree/v" + openvpn + "\n",
		"\novpn-dco-win " + pinned(`ovpn-dco-win/releases/download/([0-9.]+)/`) + " (Windows)\n",
		"https://github.com/OpenVPN/ovpn-dco-win/tree/" + pinned(`ovpn-dco-win/releases/download/([0-9.]+)/`) + "\n",
		"\ntap-windows6 " + pinned(`tap-windows6/releases/download/([0-9.]+)/`) + " (Windows)\n",
		"https://github.com/OpenVPN/tap-windows6/tree/" + pinned(`tap-windows6/releases/download/([0-9.]+)/`) + "\n",
		"\nOpenSSL " + value(t, mac, "OPENSSL_VERSION") + " (macOS)",
		"\nLZO " + value(t, mac, "LZO_VERSION") + " and LZ4 " + value(t, mac, "LZ4_VERSION") + "\n",
	} {
		if !strings.Contains(byHand, want) {
			t.Errorf("the notices lack %q", want)
		}
	}
	// Nothing of an earlier version may be left.
	for _, m := range regexp.MustCompile(`(?i)openvpn[-/ ](?:tree/)?v?([0-9]+\.[0-9]+\.[0-9]+)`).FindAllStringSubmatch(byHand, -1) {
		if m[1] != openvpn {
			t.Errorf("the notices name %s", m[0])
		}
	}
}

// The server and the agent have files of their own.
func TestNoticesOfServerAndAgent(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	for name, p := range map[string]part{serverFile: server, agentFile: agent} {
		if _, err := os.Stat(filepath.Join(p.root, filepath.FromSlash(p.packages[0]))); err != nil {
			continue // only a part of the server lies beside us
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Error(err)
			continue
		}
		has := strings.ReplaceAll(string(b), "\r\n", "\n")
		items := []item{{name: "FreeRDP"}, {name: "OpenSSL"}, {name: "zlib"}, {name: "mingw-w64"}}
		script, err := os.ReadFile(helperFolder + "/common.sh")
		for n := range items {
			items[n].version = helperVersion(string(script), items[n].name)
		}
		for _, system := range p.systems {
			found, e := goPackages(p, system)
			items, err = add(items, found), errors.Join(err, e)
		}
		if name == serverFile {
			page, e := pagePackages("../server/webui")
			items, err = append(items, page...), errors.Join(err, e)
		}
		if err != nil || len(items) < 10 {
			t.Fatalf("%s: %d packages, %v", name, len(items), err)
		}
		for _, i := range items {
			if strings.Count(has, "\n"+i.title()+"\n") != 1 || !strings.Contains(has, "\n"+i.title()+" - https://") {
				t.Errorf("%s lacks %s: go run ./tools/notices", name, i.title())
			}
		}
	}
}

func TestNoticesNameThePackagesInOurPrograms(t *testing.T) {
	_, built, found := strings.Cut(file(t, noticesFile), marker)
	if !found {
		t.Fatal("no list of packages")
	}
	listed := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^(\S+|\S.* \(font\)) (\S+) - https://`).FindAllStringSubmatch(built, -1) {
		listed[m[1]] = m[2]
	}
	want := map[string]string{}
	modules := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^\t(\S+) (v\S+)`).FindAllStringSubmatch(file(t, "go.mod"), -1) {
		modules[m[1]] = m[2]
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" { // the others have no app
		here := app
		here.root = filepath.Join("..", "..")
		shipped, err := goPackages(here, runtime.GOOS+"/"+runtime.GOARCH)
		if err != nil || len(shipped) < 10 {
			t.Fatalf("%d Go packages: %v", len(shipped), err)
		}
		for _, i := range shipped {
			want[i.name] = i.version
		}
	}
	golang, err := goItself(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	want[golang.name] = golang.version
	page, err := pagePackages(filepath.Join("..", "..", "frontend"))
	if err != nil || len(page) < 5 {
		t.Fatalf("%d packages of the page: %v", len(page), err)
	}
	for _, i := range page {
		want[i.name] = i.version
	}
	helper := file(t, helperFolder+"/common.sh")
	for _, name := range []string{"FreeRDP", "OpenSSL", "zlib", "mingw-w64"} {
		want[name] = helperVersion(helper, name)
	}
	fonts := fontVersions(file(t, "frontend/src/index.css"))
	if len(fonts) != 2 {
		t.Fatalf("index.css names %d fonts", len(fonts))
	}
	for _, m := range fonts {
		want[m[1]+" (font)"] = m[2]
	}
	for name, version := range want {
		if listed[name] != version {
			t.Errorf("the notices have %s %q, shipped is %s: go run ./tools/notices", name, listed[name], version)
		}
	}
	for name, version := range listed {
		if want[name] == "" && modules[name] != version { // for the other system
			t.Errorf("the notices have %s %s, which nobody ships", name, version)
		}
		// Named in the list, and once more above its licence.
		if strings.Count(built, "\n"+name+" "+version+"\n") != 1 {
			t.Errorf("no licence for %s", name)
		}
	}
}
