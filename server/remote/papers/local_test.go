package papers_test

import (
	"net/url"
	"os/exec"
	"strings"
	"testing"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Installers and lines carry the server's local addresses, never one in the internet, and everything else stays as it was.
func TestLocalAddresses(t *testing.T) {
	main, group, secret := vectors.Pair("main key"), vectors.ID("group"), papers.NewID()
	at := papers.ForInstaller([]string{"203.0.113.7:7443", "192.168.1.10:7443", "[fd12::1]:7443", "10.8.0.1:7443", "192.168.1.10:7443", "10.9.0.1:7444", "127.0.0.1:7443", "100.64.0.1:7443", "10.10.0.1:7443"})
	want := []string{"192.168.1.10:7443", "10.8.0.1:7443", "100.64.0.1:7443"}
	for name, c := range map[string]string{
		"one device":    vectors.Must(papers.LineCode(papers.NewJoinCode(), main, text.ID{})),
		"a group":       vectors.Must(papers.LineCode(papers.NewJoinCode(), main, group)),
		"with secret":   papers.WithSecret(vectors.Must(papers.LineCode(papers.NewJoinCode(), main, group)), secret),
		"of an old one": vectors.Must(papers.LineCode(papers.NewJoinCode(), main, group)),
	} {
		if papers.WithLocal(c, nil) != c || papers.Local(c) != nil {
			t.Errorf("%s: a code without local addresses isn't the same as before", name)
		}
		l := papers.WithLocal(c, at)
		if got := papers.Local(l); strings.Join(got, " ") != strings.Join(want, " ") || papers.SameServer(l, main) != nil {
			t.Errorf("%s: %q", name, got)
		}
		word := vectors.Must(papers.Word(ourServer, l))
		if back, code, err := papers.ReadWord(vectors.Must(papers.WordOf(papers.MSIName(word)))); err != nil || back != ourServer || code != l {
			t.Errorf("%s: %q %q %v", name, back, code, err)
		}
		if n := len(papers.MSIName(word)); n > 200 { // Windows takes 260 with the folder
			t.Errorf("%s: a file name of %d characters", name, n)
		}
	}
	c := vectors.Must(papers.LineCode(papers.NewJoinCode(), main, group))
	for _, bad := range []string{"-l", "-l1d13", "-l1d13cb007107" /* 203.0.113.7 */, "-l1d13c0a8010", "-l1d13c0a8010a-l1d13c0a8010a", "-l1d13" + strings.Repeat("c0a8010a", 4), "l1d13c0a8010a"} {
		if papers.CheckLineCode(c+bad) == nil {
			t.Error("this passes:", bad)
		}
	}
}

// The line takes the first address that gives our script, whatever others answer.
func TestUnixLineLocal(t *testing.T) {
	c := papers.WithLocal(vectors.Must(papers.LineCode(papers.NewJoinCode(), vectors.Pair("main key"), text.ID{})), papers.ForInstaller([]string{"192.168.1.10:7443", "10.8.0.1:7443"}))
	const script = "read -r code; echo \"runs with $1 $2 $3 $code\"\n"
	s := sum(script)
	line := vectors.Must(papers.UnixLineScanner(ourServer, c, s, false))
	only := vectors.Must(papers.UnixLine("https://192.168.1.10:7443", c, s))
	if strings.Contains(only, "example.com") || strings.Count(only, "https://192.168.1.10:7443") != 2 {
		t.Error("a line without a domain:", only)
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no shell here")
	}
	stranger, ours := "echo a stranger", strings.TrimSuffix(script, "\n")
	for name, x := range map[string]struct{ answers, want string }{ // by the third part of the address
		"the first one": {`*192.168*) printf '%s\n' "$ours" ;; *) exit 7 ;;`, "runs with https://192.168.1.10:7443,https://vpn.example.com:8443 - scanner " + c},
		"a stranger":    {`*192.168*) echo "$stranger" ;; *10.8*) exit 7 ;; *) printf '%s\n' "$ours" ;;`, "runs with https://vpn.example.com:8443,https://vpn.example.com:8443 - scanner " + c},
		"nobody":        {`*) exit 7 ;;`, "The server doesn't answer with the script of ProIdentity. Nothing was done."},
	} {
		cmd := exec.Command(sh, "-c", `curl() { for u in "$@"; do :; done; case "$u" in `+x.answers+` esac; }; sudo() { "$@"; }; `+line)
		cmd.Env = append(cmd.Environ(), "ours="+ours, "stranger="+stranger)
		if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != x.want {
			t.Errorf("%s: %s %v", name, out, err)
		}
	}
}

// Before anything is asked at a local address, the server proves itself for exactly this connection and this question. Whoever else is there
// reads nothing in it, not even which server is looked for.
func TestHere(t *testing.T) {
	main, settings := vectors.Pair("main key"), vectors.Key("settings key")
	var fingerprint = vectors.Must(text.FingerprintOf(main))
	w := papers.Working{MainKey: fingerprint, List: text.PaperWorkingKeys{Settings: vectors.Pair("settings key")}}
	code := vectors.Must(papers.LineCode(papers.NewJoinCode(), main, text.ID{}))
	ours, random := text.Hash(vectors.Seed("our certificate")), text.Random(vectors.Seed("random"))
	key := text.ListCode(vectors.Must(text.Sum(text.KeyMain{Keys: main})))
	query := vectors.Must(papers.HereQuery(code, random))
	values := vectors.Must(url.ParseQuery(query[1:]))
	head, ok := papers.AsksHere(values, main)
	if !ok || head.Random != random {
		t.Fatal("the server doesn't recognise its own code")
	}
	if _, ok := papers.AsksHere(values, vectors.Pair("another main key")); ok {
		t.Error("a stranger recognises it")
	}
	if other := vectors.Must(papers.HereQuery(code, text.Random{1})); strings.Contains(query, code[20:]) || other[strings.Index(other, "&"):] == query[strings.Index(query, "&"):] {
		t.Error("the question says for whom it is")
	}
	answer := func(change func(*text.AnswerHere)) papers.Here {
		a := text.AnswerHere{AnswerHead: text.AnswerHead{MainKey: fingerprint, Keys: head.Keys, Random: random, Time: 1, Result: "ok"}, Certificate: ours}
		change(&a)
		return papers.Here{Proof: vectors.Must(settings.Sign(a))}
	}
	if err := papers.OpenHere(w, key, random, answer(func(*text.AnswerHere) {}), ours); err != nil {
		t.Error(err)
	}
	for name, h := range map[string]papers.Here{
		"an earlier answer":     answer(func(a *text.AnswerHere) { a.Random = text.Random{1} }),
		"of another server":     answer(func(a *text.AnswerHere) { a.MainKey = vectors.Must(text.FingerprintOf(vectors.Pair("another main key"))) }),
		"signed by nobody":      {},
		"signed by another key": {Proof: vectors.Must(vectors.Key("another key").Sign(text.AnswerHere{AnswerHead: text.AnswerHead{MainKey: fingerprint, Keys: head.Keys, Random: random, Time: 1, Result: "ok"}, Certificate: ours}))},
	} {
		if papers.OpenHere(w, key, random, h, ours) == nil {
			t.Error("passes:", name)
		}
	}
	if papers.OpenHere(w, key, random, answer(func(*text.AnswerHere) {}), text.Hash(vectors.Seed("the certificate of a stranger in between"))) == nil {
		t.Error("somebody in between can pass the real answer on")
	}
}
