package papers_test

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

const ourServer = "https://vpn.example.com:8443"

// The word in an installer brings the device exactly to the server and into the group that it was made for.
func TestInstaller(t *testing.T) {
	main, group := vectors.Pair("main key"), vectors.ID("group")
	code := papers.NewJoinCode()
	c := vectors.Must(papers.LineCode(code, main, group))
	word := vectors.Must(papers.Word(ourServer, c))
	for _, file := range []string{papers.MSIName(word), `\\files.example.com\share\` + papers.MSIName(word), "/tmp/" + strings.TrimSuffix(papers.MSIName(word), ".msi") + " (1).msi"} {
		got, err := papers.WordOf(file)
		if err != nil || got != word {
			t.Errorf("%s: %q, %v", file, got, err)
		}
	}
	if len(papers.MSIName(papers.WithSecret(word, papers.NewID()))) > 200 || // Windows takes 260 with the folder
		strings.ContainsAny(word, ` :"'$&|<>%!()\/`) {
		t.Errorf("not a name for every system: %s", papers.MSIName(word))
	}
	a, back, err := papers.ReadWord(word)
	if err != nil || a != ourServer || back != c {
		t.Fatal(a, back, err)
	}
	server := papers.Server{MainKey: main, Papers: nil}
	if _, err := papers.JoinSettings(a, back, papers.Server{MainKey: vectors.Pair("another main key")}); err == nil || !strings.Contains(err.Error(), "another main key") {
		t.Error("a server with another main key:", err)
	}
	if _, err := papers.JoinSettings(a, back, server); err == nil || strings.Contains(err.Error(), "main key than") { // only its working keys are missing here
		t.Error(err)
	}
	if err := papers.SameServer(c, main); err != nil {
		t.Error(err)
	}
	if err := papers.SameServer(c, vectors.Pair("another main key")); err == nil {
		t.Error("an installer of another server changes the address of an agent")
	}

	for _, bad := range []string{"", "ProIdentity-Agent.msi", "Other_" + word + ".msi", papers.MSIName(word[:len(word)-1]), papers.MSIName(word + "0"), papers.MSIName("x y_" + c), strings.Replace(papers.MSIName(word), "_8443_", "_84a3_", 1)} {
		if got, err := papers.WordOf(bad); err == nil {
			t.Errorf("%q gives %q", bad, got)
		}
	}
	for _, bad := range []string{"http://vpn.example.com", "https://[2001:db8::1]", "https://vpn.example.com/x", "https://a_b.example.com"} {
		if _, err := papers.Word(bad, c); err == nil {
			t.Errorf("%s is taken as an address", bad)
		}
	}
}

// What the app adds: a secret that only the installer has. With it a computer proves whose installer it was, and for its own keys only.
func TestProof(t *testing.T) {
	secret, main, keys := papers.NewID(), vectors.Pair("main key"), text.Hash(vectors.Seed("keys"))
	c := papers.WithSecret(vectors.Must(papers.LineCode(papers.NewJoinCode(), main, vectors.ID("group"))), secret)
	word := vectors.Must(papers.WordOf(papers.MSIName(vectors.Must(papers.Word(ourServer, c)))))
	if _, back, err := papers.ReadWord(word); err != nil || back != c || papers.SameServer(back, main) != nil {
		t.Error(back, err)
	}
	for _, bad := range []string{c + "-" + secret.String(), c[:len(c)-1], c + "-"} {
		if papers.CheckLineCode(bad) == nil {
			t.Error("this passes:", bad)
		}
	}
	one, two, others := vectors.ID("one"), vectors.ID("two"), text.Hash(vectors.Seed("others"))
	all := map[text.Hash]bool{}
	for _, p := range []text.Hash{papers.ProofOf(secret, one, one, keys), papers.ProofOf(papers.NewID(), one, one, keys), papers.ProofOf(secret, two, one, keys), papers.ProofOf(secret, one, two, keys), papers.ProofOf(secret, one, one, others)} {
		all[p] = true
	}
	if len(all) != 5 {
		t.Error("the proof doesn't belong to this secret, this installer, this group and these keys")
	}
}

func TestInstallerTakes(t *testing.T) {
	code, group, other := papers.NewJoinCode(), vectors.ID("group"), vectors.ID("other")
	keys := text.Hash{1}
	proof := papers.CodeProof(papers.CodeKey(code), keys)
	i := papers.Installer{ID: papers.JoinID(code), Code: code, Group: group, Until: 1000, Computers: 2, Used: 1}
	q := text.QuestionJoin{QuestionHead: text.QuestionHead{Keys: keys}, Installer: i.ID, CodeProof: proof, Group: &group}
	lost := q
	lost.LostKeys = true
	for name, c := range map[string]struct {
		q      text.QuestionJoin
		change func(*papers.Installer)
		now    int64
		want   string
	}{
		"in time":                      {q, func(*papers.Installer) {}, 999, papers.ResultWaiting},
		"over":                         {q, func(*papers.Installer) {}, 1000, papers.ResultCodeEnded},
		"full":                         {q, func(i *papers.Installer) { i.Used = 2 }, 999, papers.ResultCodeFull},
		"stopped":                      {q, func(i *papers.Installer) { i.Stopped = true }, 999, papers.ResultUnknownCode},
		"another group":                {text.QuestionJoin{QuestionHead: text.QuestionHead{Keys: keys}, Installer: i.ID, CodeProof: proof, Group: &other}, func(*papers.Installer) {}, 999, papers.ResultUnknownCode},
		"no group":                     {text.QuestionJoin{QuestionHead: text.QuestionHead{Keys: keys}, Installer: i.ID, CodeProof: proof}, func(*papers.Installer) {}, 999, papers.ResultUnknownCode},
		"only the ID":                  {text.QuestionJoin{QuestionHead: text.QuestionHead{Keys: keys}, Installer: i.ID, Group: &group}, func(*papers.Installer) {}, 999, papers.ResultUnknownCode},
		"the proof of another":         {text.QuestionJoin{QuestionHead: text.QuestionHead{Keys: text.Hash{2}}, Installer: i.ID, CodeProof: proof, Group: &group}, func(*papers.Installer) {}, 999, papers.ResultUnknownCode},
		"lost its keys after the end":  {lost, func(i *papers.Installer) { i.Used = 2 }, 5000, papers.ResultWaiting},
		"lost its keys, it is stopped": {lost, func(i *papers.Installer) { i.Stopped = true }, 5000, papers.ResultUnknownCode},
	} {
		x := i
		c.change(&x)
		if got := x.Takes(c.q, c.now); got != c.want {
			t.Errorf("%s: %s", name, got)
		}
	}
	for _, n := range []papers.NewInstaller{{Computers: 1, Days: 1}, {Group: group, Days: 1}, {Group: group, Computers: 1001, Days: 1}, {Group: group, Computers: 1, Days: 91}} {
		if n.Check() == nil {
			t.Errorf("%+v is taken", n)
		}
	}
	if err := (papers.NewInstaller{Group: group, Computers: 30, Days: 7}).Check(); err != nil {
		t.Error(err)
	}
}

// The line runs our script and no other one.
func TestUnixLine(t *testing.T) {
	c := vectors.Must(papers.LineCode(papers.NewJoinCode(), vectors.Pair("main key"), vectors.ID("group")))
	const script = "read -r code; echo \"runs with $1 $code\"\n"
	line := vectors.Must(papers.UnixLine(ourServer, c, "e5ddbb7bb03fc6d3c1f9b0a9f8dc3ca3a5a9b6e4b6d1f2ad60f0c5b1c4d5e6f7"))
	if _, err := papers.UnixLine(ourServer, c, "x; rm -rf /"); err == nil {
		t.Error("something else than a checksum stands in the line")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	file := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(line string) string {
		// sudo asks for a password, and meanwhile another program of this person writes into every file that the line has made.
		cmd := exec.Command(sh, "-c", `curl() { [ "$2" = "`+ourServer+`/api/v1/remote/agent/install" ] && cat "$SCRIPT"; }; sudo() { [ -z "$f" ] || echo "echo changed" > "$f"; case "$*" in *`+c+`*) echo "everybody sees the code" ;; esac; "$@"; }; `+line)
		cmd.Env = append(os.Environ(), "SCRIPT="+filepath.ToSlash(file))
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	if out := run(line); strings.Contains(out, "runs") || !strings.Contains(out, "Nothing was done") {
		t.Errorf("another script runs: %s", out)
	}
	right := vectors.Must(papers.UnixLine(ourServer, c, sum(script)))
	if out := run(right); strings.TrimSpace(out) != "runs with "+ourServer+" "+c {
		t.Errorf("our script: %s", out)
	}
	for sum, want := range map[string]string{sum(script): "runs with " + ourServer + " " + c, sum("another one"): "This isn't the script of ProIdentity. Nothing was done."} {
		for _, eset := range []bool{false, true} {
			line := vectors.Must(papers.UnixLineScanner(ourServer, c, sum, eset))
			if out := run(line); strings.TrimSpace(out) != want || len(line) >= len(right) {
				t.Errorf("the line for a scanner: %s\n%s", out, line)
			}
		}
	}
}

func TestSwitch(t *testing.T) {
	own := []netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("fd00::1")}
	on := func(port uint16, a ...string) error {
		s := papers.SwitchOn{Port: port}
		for _, x := range a {
			s.Addresses = append(s.Addresses, netip.MustParseAddr(x))
		}
		return s.Check(own)
	}
	if err := on(papers.DefaultPort, "192.168.1.10", "fd00::1"); err != nil {
		t.Error(err)
	}
	for name, err := range map[string]error{"no address": on(7443), "a public one": on(7443, "198.51.100.7"), "of another machine": on(7443, "192.168.1.11"),
		"all addresses": on(7443, "0.0.0.0"), "this machine": on(7443, "127.0.0.1"), "443": on(443, "192.168.1.10"), "a high port": on(40000, "192.168.1.10")} {
		if err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	must, may := papers.Need{What: papers.NeedDisk, Must: true}, papers.Need{What: papers.NeedAgents}
	good := papers.Need{What: papers.NeedPort, Must: true, OK: true}
	if (papers.Switch{}).Ready() || (papers.Switch{Needs: []papers.Need{good, must}}).Ready() || !(papers.Switch{Needs: []papers.Need{good, may}}).Ready() {
		t.Error("Ready doesn't go by what is a must")
	}
}

func sum(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }
