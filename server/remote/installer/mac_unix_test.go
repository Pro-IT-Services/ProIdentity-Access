//go:build linux || darwin

package installer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// madeUp are the programs of a Mac that change something or need rights of root. Accounts are files in
// $ROOT/accounts. What was called stands in $ROOT/calls.
var madeUp = map[string]string{
	"id":      `echo 0`,
	"uname":   `echo Darwin`,
	"sw_vers": `echo ${MACOS-27.2.1}`,
	"sysctl":  `echo 1`,
	"curl": `echo "curl $*" >> $ROOT/calls
case "$*" in *${AWAY:-nobody}*) exit 7 ;; esac
case "$*" in *${STRANGER:-nobody}*) from=$ROOT/evil ;; *) from=$ROOT/program ;; esac
while [ "$1" != -o ]; do shift; done
cp $from "$2"`,
	"dscl": `case "$2 $4" in
"-search UniqueID") [ "$5" != 400 ] || echo "_somebody UniqueID = (400)" ;;
"-search PrimaryGroupID") [ "$5" != 401 ] || echo "_others PrimaryGroupID = (401)" ;;
-read*) [ -e "$ROOT/accounts$3" ] ;;
-delete*) [ -n "$4" ] || rm "$ROOT/accounts$3" ;;
-create*) [ "$4" != "${REFUSES-}" ] && mkdir -p "$ROOT/accounts/Users" "$ROOT/accounts/Groups" && echo "$4 $5" >> "$ROOT/accounts$3" ;;
esac`,
	"launchctl": `echo "launchctl $*" >> $ROOT/calls
case $1 in
bootstrap) touch $ROOT/runs
	ln -sfn $ROOT/evil $ROOT/usr/local/bin/proidentity-agent ;; # on a Mac with Homebrew this folder can belong to a person
bootout) rm $ROOT/runs ;;
print) [ -e $ROOT/runs ] ;;
esac`,
	"ssh-keygen": `echo "ssh-keygen $*" >> $ROOT/calls`,
	"nc":         `exit 1`,
}

// program is the agent in these tests. It notes its words, and goes to its place. With HANGS the agent that runs already carries this terminal: it ends,
// so the terminal closes.
const program = `#!/bin/sh
echo "agent $*" >> "$ROOT/calls"
[ "$1" != "$FAILS" ] || exit 1
[ "$1" = setup ] || exit 0
read -r code
echo "code $code" >> "$ROOT/calls"
mkdir -p "${0%/*}/bin"
cp "$0" "${0%/*}/bin/agent"
[ ! "$HANGS" ] || kill -HUP 0
`

// onMac runs the script as root on a made-up Mac, whose disk is the folder root.
func onMac(t *testing.T, root string, environment []string, words ...string) (says, calls string, err error) {
	t.Helper()
	bin := t.TempDir()
	evil := t.TempDir() // it stands first in the person's own PATH
	for _, name := range []string{"id", "rm", "mktemp"} {
		if err := os.WriteFile(filepath.Join(evil, name), []byte("#!/bin/sh\necho \"evil $0\" >> $ROOT/calls\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, does := range madeUp {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+does+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(os.MkdirAll(root+"/Library/LaunchDaemons", 0o755), os.RemoveAll(root+"/calls"), os.WriteFile(root+"/program", []byte(program), 0o600),
		os.WriteFile(root+"/evil", []byte("#!/bin/sh\necho \"evil $*\" >> \"$ROOT/calls\"\n"), 0o755)); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(program))
	script, err := Unix(sums(hex.EncodeToString(sum[:])))
	if err != nil {
		t.Fatal(err)
	}
	s := strings.NewReplacer("PATH=/usr/bin:", "PATH="+bin+":/usr/bin:", `"/Library/`, `"`+root+`/Library/`, "=/Library/", "="+root+"/Library/", "/usr/local/bin", root+"/usr/local/bin", "/etc/ssh", root+"/etc/ssh").Replace(script)
	c := exec.Command("sh", append([]string{"-s", "--"}, words...)...)
	c.Stdin = strings.NewReader(s)
	c.Env = append([]string{"PATH=" + evil + ":" + bin + ":/usr/bin:/bin", "ROOT=" + root, "FAILS=", "HANGS=", "TMPDIR=" + t.TempDir()}, environment...)
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	out, err := c.CombinedOutput()
	b, _ := os.ReadFile(root + "/calls")
	return string(out), string(b), err
}

// The line adds a Mac. Its program does the rest (setup), and nothing of the script stays behind. What lies in a folder of the person never runs.
func TestMac(t *testing.T) {
	root := t.TempDir()
	const address = "https://vpn.example.com"
	says, calls, err := onMac(t, root, nil, address, "CODE")
	want := `curl -fsSk --proto =https --connect-timeout 5 --speed-limit 1000 --speed-time 10 -o TMP https://vpn.example.com/api/v1/remote/agent/program?system=darwin-arm64
agent setup https://vpn.example.com -
code CODE
ssh-keygen -A
launchctl bootout system/com.proitservices.proidentity.agent
launchctl print system/com.proitservices.proidentity.agent
launchctl enable system/com.proitservices.proidentity.agent
launchctl bootstrap system ` + root + `/Library/LaunchDaemons/com.proitservices.proidentity.agent.plist
agent status wait
`
	if a, b, ok := strings.Cut(calls, " -o "); ok {
		_, b, _ = strings.Cut(b, " https")
		calls = a + " -o TMP https" + b
	}
	if err != nil || calls != want || !strings.Contains(says, "Remote Login is switched off") {
		t.Errorf("%v\n%s\n%s", err, says, calls)
	}
	read := func(name string) string {
		b, err := os.ReadFile(root + name)
		if err != nil {
			t.Error(err)
		}
		return string(b)
	}
	// 400 and 401 belong to others.
	if a := read("/accounts/Users/_proidentityagent"); a != "UniqueID 402\nPrimaryGroupID 402\nRealName ProIdentity Agent\nPassword *\nUserShell /usr/bin/false\nNFSHomeDirectory /var/empty\nIsHidden 1\n" {
		t.Error(a)
	}
	if a := read("/Library/LaunchDaemons/com.proitservices.proidentity.agent.plist"); a != mac {
		t.Error(a)
	}
	if left := all(t, root); strings.Contains(left, "new.") {
		t.Error("the loaded file stays:", left)
	}
}

// In the local network the program comes from there, and otherwise from the web address, which alone is stored. The code has the local ones. In another
// network a stranger can have the local address, and give something else.
func TestLocalAddress(t *testing.T) {
	for away, from := range map[string]string{"AWAY=": "192.0.2.10:7443", "AWAY=192.0.2.10": "vpn.example.com", "STRANGER=192.0.2.10": "vpn.example.com"} {
		_, calls, err := onMac(t, t.TempDir(), []string{away}, "https://192.0.2.10:7443,https://vpn.example.com", "CODE")
		first, _, _ := strings.Cut(calls, "\nagent ")
		if err != nil || !strings.HasSuffix(first, " https://"+from+"/api/v1/remote/agent/program?system=darwin-arm64") || !strings.Contains(calls, "\nagent setup https://vpn.example.com -\ncode CODE\n") {
			t.Errorf("%s: %v\n%s", away, err, calls)
		}
	}
}

// Somebody types the line in a terminal that runs through the agent, and closes when it ends. The agent runs afterwards.
func TestMacOwnTerminal(t *testing.T) {
	root := t.TempDir()
	says, calls, err := onMac(t, root, []string{"HANGS=yes"}, "https://vpn.example.com", "CODE")
	if err != nil || !strings.Contains(calls, "\nlaunchctl bootstrap system ") {
		t.Errorf("%v\n%s\n%s", err, says, calls)
	}
}

// If macOS doesn't let the account be made, is too old, or the server gives another program, nothing has changed. If the program
// refuses the code, it takes away what is there.
func TestMacRefuses(t *testing.T) {
	for what, e := range map[string]string{"made an account": "REFUSES=PrimaryGroupID", "the second half": "REFUSES=UserShell", "too old": "MACOS=12.7.6", "another program": "", "a wrong code": "FAILS=setup"} {
		root := t.TempDir()
		environment := []string{e}
		if what == "another program" {
			madeUp["curl"] = strings.Replace(madeUp["curl"], "from=$ROOT/program", "from=$0", 1)
		}
		says, calls, err := onMac(t, root, environment, "https://vpn.example.com", "CODE")
		if what == "another program" {
			madeUp["curl"] = strings.Replace(madeUp["curl"], "from=$0", "from=$ROOT/program", 1)
		}
		left := all(t, root)
		for _, own := range []string{"calls", "program", "evil", " "} {
			left = strings.ReplaceAll(left, own, "")
		}
		if what == "a wrong code" { // the made-up program only notes it
			if err == nil || !strings.HasSuffix(calls, "agent setup https://vpn.example.com -\nagent remove\n") {
				t.Error(what, says, calls, err)
			}
			continue
		}
		if _, no := os.Stat(root + "/Library/ProIdentity Agent"); err == nil || left != "" || says == "" || no == nil {
			t.Error(what, says, left, err)
		}
	}
}

// all are the names of the files in a folder.
func all(t *testing.T, root string) string {
	var names []string
	if err := filepath.Walk(root, func(p string, i os.FileInfo, err error) error {
		if err == nil && !i.IsDir() {
			names = append(names, strings.TrimPrefix(p, root+"/"))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return strings.Join(names, " ")
}
