package relsig

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func agent() *AgentRelease {
	r := &AgentRelease{Version: "0.9.3", Date: time.Date(2027, 6, 1, 9, 0, 0, 0, time.UTC), Oldest: "0.9.1", MinWindows: "10.0.14393"}
	for i, s := range AgentSystems {
		r.Files = append(r.Files, AgentFile{System: s, File: "proidentity-agent-0.9.3-" + s, Size: int64(20971520 + i), SHA256: strings.Repeat("0123456789abcdef", 4)})
	}
	return r
}

func TestAgentText(t *testing.T) {
	text, err := agent().Text()
	if err != nil {
		t.Fatal(err)
	}
	if head := "proidentity-agent-release-v1\nversion:5:0.9.3\ndate:20:2027-06-01T09:00:00Z\noldest:5:0.9.1\nmin-windows:10:10.0.14393\ndarwin-amd64:110:0123456789abcdef"; !strings.HasPrefix(string(text), head) {
		t.Errorf("the text begins with\n%s", text)
	}
	if len(text) > MaxText-300 { // room for longer names and numbers
		t.Errorf("the text has %d bytes", len(text))
	}
	if !slices.IsSorted(AgentSystems) {
		t.Error("the systems aren't in the order of the text")
	}
	missing := agent()
	missing.Files = slices.Delete(missing.Files, 3, 4)
	if _, err := missing.Text(); err == nil || !strings.Contains(err.Error(), "linux-arm64") {
		t.Errorf("a release without the file for a system: %v", err)
	}
}

func TestCheckAgent(t *testing.T) {
	release, offline, next, _ := testKeys(t)
	text, _ := agent().Text()
	check := func(text []byte, sigs string) error { _, err := program(t).CheckAgent(text, sigs); return err }
	r, err := program(t).CheckAgent(text, release.sign(text))
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := r.File("linux-arm64"); !ok || f.Size != 20971523 || f.File != "proidentity-agent-0.9.3-linux-arm64" || r.Oldest != "0.9.1" {
		t.Errorf("read as %+v", r)
	}

	// A later release may have files for systems that this program doesn't know.
	more := []byte(strings.Replace(string(text), "unix-setup:", "linux-riscv64:78:"+strings.Repeat("0", 64)+" 5 agent-riscv\nunix-setup:", 1))
	if err := check(more, release.sign(more)); err != nil {
		t.Errorf("with a further system: %v", err)
	}

	// Neither an app nor a server passes for an agent, nor the other way round.
	app, _ := appRelease().Text()
	refused(t, "an app", check(app, release.sign(app)), "isn't a proidentity-agent-release-v1")
	_, err = program(t).Check(ServerRelease, "linux-amd64", text, release.sign(text))
	refused(t, "an agent as server package", err, "isn't a proidentity-server-release-v1")
	_, err = ParseRelease(agentRelease, text)
	refused(t, "an agent as another release", err, "not the label")

	refused(t, "changed", check(append([]byte{}, more...), release.sign(text)), "Ed25519 signature")
	halves := strings.SplitAfter(release.sign(text), "\n")
	refused(t, "without ML-DSA", check(text, halves[0]+halves[1]), "ML-DSA signature")
	if err := check(text, next.sign(text)); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("an unknown key: %v", err)
	}
	list := offline.signList(ListText(1, listDate, next.public()), next)
	if err := check(text, release.sign(text)+list); !errors.Is(err, ErrWithdrawnKey) {
		t.Errorf("a withdrawn key: %v", err)
	}
	if err := check(text, next.sign(text)+list); err != nil {
		t.Errorf("the new key: %v", err)
	}
	if _, err := (&Keys{}).CheckAgent(text, release.sign(text)); !errors.Is(err, ErrNoKeys) {
		t.Errorf("a program without keys: %v", err)
	}

	for name, c := range map[string]struct{ from, to, want string }{
		"itself as the oldest":        {"oldest:5:0.9.1", "oldest:5:0.9.3", "isn't an earlier one"},
		"a newer one as oldest":       {"oldest:5:0.9.1", "oldest:5:0.9.4", "isn't an earlier one"},
		"a path":                      {"110:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 20971520 proidentity-agent-0.9.3-darwin-amd64", "71:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1 ../x", "unsafe"},
		"one name twice":              {"0.9.3-darwin-arm64", "0.9.3-darwin-amd64", "twice"},
		"a system twice":              {"darwin-arm64:", "darwin-amd64:", "not in order"},
		"a system in the wrong place": {"darwin-arm64:", "xdarwin-arm64:", "not in order"},
		"a file without a size":       {" 20971520 ", " 20971520-", "malformed file"},
		"something behind it":         {"windows-amd64-setup:", "windows-amd64-setup:\nx", "field"},
	} {
		bad := []byte(strings.Replace(string(text), c.from, c.to, 1))
		if string(bad) == string(text) {
			t.Errorf("%s: nothing was changed", name)
		}
		refused(t, name, check(bad, release.sign(bad)), c.want)
	}
	head := text[:strings.Index(string(text), "darwin-amd64")]
	refused(t, "no files", check(head, release.sign(head)), "names no file")
}
