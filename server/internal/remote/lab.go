//go:build linux && lab

package remote

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"proidentity/internal/pushauth"
	"proidentity/internal/remote/phones"
	"proidentity/internal/remote/store"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
	"proidentity/remote/tunnel"
)

// For test machines: remote management without the conditions of the real way to switch it on
// (docs/internal/first-terminal.md). No release has this file (K16).
const labBuild = true

var labWords = []string{"lab"}

const labUsage = `Usage: proidentity remote lab COMMAND

  on ADDRESS[,ADDRESS]  opens the private port on these addresses of this machine. Then a full
                        admin sets it up in the Access app
  off                   like "remote off"
  forget                begins anew: deletes people, devices and recordings. Nobody can open them
                        with a new main key

For tests of the tunnel: on ADDRESS NUMBER opens its port, too, and prints the places of so many
made-up computers outside. panic makes an error in the program.
`

// phonesWith is the stand-in for ProIdentity if the file that it writes lies in the state folder
// (phones/standin/serve), and otherwise ProIdentity itself.
func phonesWith(state string, a pushauth.Account) (phoneService, error) {
	b, err := os.ReadFile(filepath.Join(state, "proidentity-standin"))
	if os.IsNotExist(err) {
		return phones.New(pushauth.Here().Client(a)), nil
	}
	var at struct {
		URL   string          `json:"url"`
		Roots []pushauth.Root `json:"roots"`
	}
	if err == nil {
		err = json.Unmarshal(b, &at)
	}
	return phones.New(pushauth.NewCloud(at.URL, at.Roots).Client(a)), err
}

func (c *Control) lab(args []string) (string, int) {
	if len(args) < 2 {
		return labUsage, 2
	}
	switch args[1] {
	case "on":
		return c.labOn(args[2:])
	case "off":
		return c.run([]string{"off"})
	case "forget":
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.setup != nil && !c.off {
			return "ERROR: it is on. First: proidentity remote lab off", 1
		}
		if err := c.forgetEverything(); err != nil {
			return "ERROR: " + err.Error(), 1
		}
		c.setup, c.keys, c.list, c.access, c.recordings = nil, nil, nil, rights{}, openRecordings(c.host.State)
		c.installers, c.scanners, c.agents.updates, c.outside, c.permit = installers{}, scanners{}, updates{}, outside{}, permit{}
		return "Forgotten. To begin anew: proidentity remote lab on ADDRESS", 0
	case "panic":
		c.work.Go("lab", func() { panic("asked for by the lab") })
		return "done", 0
	}
	return labUsage, 2
}

// labOutside is the program cmd/lab's view of a computer outside.
type labOutside struct {
	Address  string          `json:"address"`
	Settings tunnel.Settings `json:"settings"`
}

// madeUp is an accepted computer that nobody has ever seen, and its place. It has no certificate, so the relay closes every connection of it.
func (c *Control) madeUp(s *setup) (x labOutside, err error) {
	private := tunnel.NewPrivateKey()
	keys := text.KeyAgent{WireGuard: text.WireGuardKey(private.Public()), HPKE: text.HPKEKey{1}, MainKey: text.Fingerprint{1}}
	k, err := sign.NewKey()
	if err == nil {
		keys.Keys, err = k.Public()
	}
	d := &device{ID: papers.NewID(), State: accepted, Name: "made up"}
	if err == nil {
		d.Keys, err = text.Bytes(keys)
	}
	if err == nil {
		err = d.read()
	}
	if err != nil {
		return x, err
	}
	p := tunnel.NewDevice(d.ID, keys)
	s.Agents, c.outside.Places = append(s.Agents, d), append(c.outside.Places, p)
	relay, err := netip.ParseAddrPort(s.Key.Addr)
	return labOutside{c.outside.Address, tunnel.Settings{Private: private, Shared: p.Shared, Addr: p.Addr, Server: s.Key.Private.Public(), Relay: relay}}, err
}

func (c *Control) labOn(args []string) (string, int) {
	fail := func(err error) (string, int) { return "ERROR: " + err.Error(), 1 }
	n := 0
	if len(args) > 1 {
		if n, _ = strconv.Atoi(args[1]); n < 1 {
			return labUsage, 2
		}
	}
	if len(args) == 0 || n > 100 {
		return labUsage, 2
	}
	var listen []netip.Addr
	for _, a := range strings.Split(args[0], ",") {
		at, err := netip.ParseAddr(a)
		if err != nil {
			return fail(err)
		}
		listen = append(listen, at)
	}
	c.mu.Lock()
	h := c.host
	wasOn := c.setup != nil && !c.off
	c.mu.Unlock()
	if wasOn {
		return fail(fmt.Errorf("it is on already. First: remote lab off"))
	}
	if _, err := h.Prepare(); err != nil { // also makes the state folder
		return fail(err)
	}
	var list []labOutside
	var made error
	port := ""
	if n > 0 {
		port = netip.AddrPortFrom(listen[0], papers.TunnelPort).String()
	}
	if err := c.startWith(func(s *setup) {
		s.listen(listen, papers.DefaultPort)
		for range n {
			x, err := c.madeUp(s)
			list, made = append(list, x), errors.Join(made, err)
		}
		made = errors.Join(made, c.store(fileOutside, c.outside))
	}, port, store.Event{Username: "root"}); err != nil || made != nil {
		return fail(errors.Join(err, made))
	}
	if err := c.bringUp(); err != nil {
		c.pause(err)
		return fail(err)
	}
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end) && !c.ready(); {
		time.Sleep(100 * time.Millisecond)
	}
	if n == 0 {
		return c.status()
	}
	out, err := json.MarshalIndent(list, "", " ")
	if err != nil {
		return fail(err)
	}
	return string(out), 0
}

func (c *Control) ready() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.relay.has) > 0 && (len(c.tunnel.has) > 0 || !c.outside.On)
}
