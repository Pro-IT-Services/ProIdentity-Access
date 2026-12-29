//go:build linux

package remote

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"proidentity/internal/remote/host"
	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/update"
)

// The scanner on the same machine as this server, for whoever wants all in one. A full admin starts it with one click. It is installed by the same
// script as on any other machine, and two people have to let it in, too.
//
// With Docker it is a container that waits beside this one since the installation, for a line in the folder that both share
// (docker/docker-compose.beside.yml). The first one it gets by itself.

type here struct {
	Join text.ID    `json:"join,omitzero"` // the line that it came with
	Keys *text.Hash `json:"keys,omitempty"`
}

// installing is what happens now, or has happened last. It isn't stored.
type installing struct {
	runs   bool
	failed string
}

// besideFolder is that folder. Tests replace it.
var besideFolder = "/run/proidentity-scanner"

func besideWaits() bool { s, err := os.Stat(besideFolder); return err == nil && s.IsDir() }

const (
	scannerSetupTime = 30 * time.Minute // ClamAV's packages, on a slow line
	askTime          = time.Minute
)

// scannerNeeds is the least free memory, in MB. One box may take so much, and with less this server itself would run out of it, and with it the VPN.
var scannerNeeds = 2000

func (c *Control) scannerHere() papers.ScannerHere {
	x := papers.ScannerHere{State: papers.ScannerNone, Memory: freeMemory()}
	c.mu.Lock()
	defer c.mu.Unlock()
	x.Docker = c.host.Containers && !besideWaits()
	var d *device
	if k := c.scanners.Here.Keys; k != nil {
		d = c.device(func(d *device) bool { return d.sum == *k })
	}
	switch gone := d == nil || d.State == removed || c.list == nil; {
	case c.installing.runs:
		x.State = papers.ScannerInstall
	case gone && c.installing.failed != "":
		x.State, x.Why = papers.ScannerFailed, c.installing.failed
	case gone:
	case d.State == waiting:
		x.State = papers.ScannerWaits
	case d.events != nil:
		x.State = papers.ScannerRuns
	default:
		x.State, x.Why = papers.ScannerFailed, "it isn't connected now. On the server: "+c.scannerStatus()
	}
	return x
}

func (c *Control) scannerStatus() string {
	if c.host.Containers {
		return "sudo proidentity scanner status"
	}
	return "systemctl status proidentity-scanner"
}

// freeMemory is in MB, as Linux says it.
func freeMemory() int {
	b, _ := os.ReadFile("/proc/meminfo")
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "MemAvailable:" {
			n, _ := strconv.Atoi(f[1])
			return n >> 10
		}
	}
	return 0
}

func (c *Control) getScannerHere(w http.ResponseWriter, _ *http.Request, _ remotehook.Caller) { reply(w, c.scannerHere()) }

func (c *Control) postScannerHere(w http.ResponseWriter, r *http.Request, who remotehook.Caller) {
	second, err := c.people.secondFactor(who.Person)
	if err != nil {
		refusePerson(w, err)
		return
	}
	if !second {
		refuseWith(w, notReady("Your account has no two-factor sign-in. Switch it on in your profile"))
		return
	}
	if x := c.scannerHere(); x.State != papers.ScannerNone && x.State != papers.ScannerFailed {
		refuseWith(w, notReady("There is a scanner on this server already"))
		return
	} else if x.Memory < scannerNeeds {
		refuseWith(w, notReady("This server has too little free memory for a scanner. Put it on a machine of its own"))
		return
	}
	c.installers.remember(c, r)
	c.mu.Lock()
	address := ""
	if c.on() {
		address = c.address(r)
	}
	c.mu.Unlock()
	line, err := c.bringScanner(address, store.Event{Person: who.Person, Username: who.Username})
	if err != nil {
		refuseWith(w, err)
		return
	}
	x := c.scannerHere()
	if x.Docker {
		x.Line = line
	}
	reply(w, x)
}

// scannerBeside gives the container that waits beside this one its line, as soon as somebody has set remote management up. It then waits in the
// app like any other. Only the first time: one that somebody has taken out doesn't come back by itself.
func (c *Control) scannerBeside() {
	if !besideWaits() || freeMemory() < scannerNeeds {
		return
	}
	c.mu.Lock()
	address := ""
	if c.host.Containers && c.on() && c.list != nil && c.scanners.Here.Join == (text.ID{}) {
		address = c.address(&http.Request{})
	}
	c.mu.Unlock()
	if papers.CheckAddress(address) != nil {
		return
	}
	if _, err := c.bringScanner(address, store.Event{}); err != nil {
		log.Printf("ERROR: remote management: the scanner beside this server gets no line: %v", err)
	}
}

// bringScanner makes a line for a scanner on this machine, and sets it up with it, but for a server from "git clone": there root types the line.
func (c *Control) bringScanner(address string, by store.Event) (line string, err error) {
	c.openAgents()
	c.mu.Lock()
	k, pack, byHand := c.keys, c.agents.pack, c.host.Containers && !besideWaits()
	c.mu.Unlock()
	switch {
	case pack == nil:
		return "", errNoAgents
	case papers.CheckAddress(address) != nil:
		return "", invalid("open this page under the https:// address of the server")
	}
	j, err := c.newJoin(by.Username)
	if err != nil {
		return "", err
	}
	code, err := papers.LineCode(j.Code, k.server.MainKey, text.ID{})
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.installing.runs { // somebody else has just clicked
		return "", nil
	}
	c.scanners.Here, c.installing = here{Join: papers.JoinID(j.Code)}, installing{runs: !byHand}
	c.saveScanners()
	by.Kind, by.Detail = scannerMade, "a scanner for copied files on this server"
	c.note(by)
	if byHand {
		return "docker/scanner.sh on " + address + " " + code, nil
	}
	c.work.Go("scanner", func() {
		why := ""
		if err := c.installScanner(pack, address, code); err != nil {
			log.Printf("ERROR: remote management: the scanner can't be installed: %v", err)
			why = err.Error()
		}
		asked := func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.scanners.Here.Keys != nil }
		for end := time.Now().Add(askTime); why == "" && !asked(); time.Sleep(200 * time.Millisecond) { // it makes its keys first
			if time.Now().After(end) {
				why = "it hasn't asked this server. On the server: " + c.scannerStatus()
			}
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		c.installing = installing{failed: why}
	})
	return "", nil
}

func (c *Control) installScanner(pack *update.Package, address, code string) error {
	c.mu.Lock()
	script, docker := filepath.Join(c.host.State, "scanner-setup.sh"), c.host.Containers
	c.mu.Unlock()
	if docker { // docker/scanner-waits.sh reads it and deletes it
		return host.Write(filepath.Join(besideFolder, "new"), []byte(address+" "+code+"\n"), 0o600)
	}
	from, err := pack.Open("unix-setup")
	if err != nil {
		return err
	}
	defer from.Close()
	to, err := os.OpenFile(script, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(script)
	f, _ := pack.File("unix-setup")
	if err := errors.Join(update.Copy(to, from, f), to.Close()); err != nil { // its checksum, once more
		return err
	}
	out, err := runSetup(c.host.Service, script, address, code)
	if err == nil {
		return nil
	}
	last := ""
	for line := range strings.Lines(out) {
		if l := strings.TrimSpace(line); l != "" {
			last = l
		}
	}
	return fmt.Errorf("%.300s (%w)", last, err)
}

// runSetup starts it as a service of its own, so that it goes on whatever happens to this one. The code goes through the standard input, so
// nobody reads it in the list of processes. Tests replace it.
var runSetup = func(service, script, address, code string) (string, error) {
	ctx, stop := context.WithTimeout(context.Background(), scannerSetupTime)
	defer stop()
	cmd := exec.CommandContext(ctx, "systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--unit="+service+"-scanner-setup", "/bin/sh", script, address, "-", "scanner")
	cmd.Stdin, cmd.WaitDelay = strings.NewReader(code+"\n"), time.Second
	out, err := cmd.CombinedOutput()
	return string(out), err
}
