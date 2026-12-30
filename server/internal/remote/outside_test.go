//go:build linux && lab

package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/internal/remotehook"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/local"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/sign"
	"proidentity/remote/text"
	"proidentity/remote/tunnel"
)

// The whole way of a computer outside: the first installer for them opens the port, the computer waits apart, and only when somebody has let
// it in it gets a place in the tunnel, for itself alone. Without a yes, after its removal and after "off" there is none.
func TestOutside(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.c.outside = outside{} // nobody has switched it on yet
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.until("the relay has its port", func() bool { return len(m.c.relay.has) == 1 && m.c.tunnel.conn != nil })
	told, boss := m.tells(), m.boss()
	group := boss.List.Groups[0].ID
	petra := remotehook.Caller{Person: "u9", Username: "petra", Admin: true}
	ask := m.panel(petra)
	how := func() (x papers.Outside) {
		check(t, boss.Call("GET", "/v1/app/outside", nil, &x))
		return x
	}
	if x := how(); x.On || !x.Ready || x.Port != m.c.setup.TunnelPort || x.To != "127.0.0.1" || len(m.c.tunnel.has) != 0 {
		t.Errorf("before the first installer: %+v", x)
	}

	inside := m.connected("SRV-INSIDE")
	if _, _, err := inside.Tunnel(false); err == nil || err.Error() != "not-outside" {
		t.Error("a place while it is switched off:", err)
	}
	// It was asked because it doesn't reach the private port. The app hears that only while it isn't connected, and opens the port with one click.
	if x := m.find(boss, "SRV-INSIDE"); x.Shut != 0 {
		t.Error("it is connected, so it reaches the port:", x.Shut)
	}
	m.c.mu.Lock()
	d1 := m.c.device(func(d *device) bool { return d.Name == "SRV-INSIDE" })
	events := d1.events
	d1.events = nil
	m.c.mu.Unlock()
	if x := m.find(boss, "SRV-INSIDE"); x.Shut != m.c.setup.Port {
		t.Error("nobody hears that it doesn't reach the private port:", x.Shut)
	}
	refused(t, papers.CodeNotAllowed, m.newcomer("u4").Call("POST", "/v1/app/outside", nil, nil))
	refused(t, papers.CodeNotReady, boss.Call("POST", "/v1/app/outside", nil, nil)) // nobody knows yet where they find it
	m.c.mu.Lock()
	d1.events = events
	m.c.mu.Unlock()

	var i papers.Installer
	refused(t, papers.CodeNotReady, boss.Call("POST", "/v1/app/installers", papers.NewInstaller{Group: group, Computers: 3, Days: 7, Outside: true}, nil)) // nobody knows yet where they find it
	check(t, ask("POST", "/installers", papers.NewInstaller{Group: group, Computers: 3, Days: 7, Outside: true}, &i))
	if x := how(); !i.Outside || !x.On || x.Address != "vpn.example.com:51850" || x.Last != 0 {
		t.Errorf("%+v %+v", i, x)
	}
	if s := told.one(t, "Computers outside can connect now"); !strings.Contains(s, "petra") {
		t.Error(s)
	}
	m.until("the port is open", func() bool { return len(m.c.tunnel.has) == 1 })
	port := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), m.c.setup.TunnelPort)
	refused(t, papers.CodeInvalid, ask("POST", "/switch/outside", papers.SetOutside{On: true, Address: "vpn.example.com"}, nil))
	refused(t, papers.CodeNotAllowed, m.panel(bernd)("POST", "/switch/outside", papers.SetOutside{}, nil))
	check(t, ask("POST", "/switch/outside", papers.SetOutside{On: true, Address: port.String()}, nil))

	d, said := m.comes(m.c.installers.List[0].Code, group, "PC-HOME")
	var waits []papers.WaitingDevice
	check(t, boss.Call("GET", "/v1/app/waiting", nil, &waits))
	if said != waiting || len(waits) != 1 || !waits[0].Outside {
		t.Fatalf("%s %+v", said, waits)
	}
	if _, _, err := d.Tunnel(false); err == nil || err.Error() != "not-accepted" || len(m.c.outside.Places) != 0 {
		t.Error("a place before anybody has let it in:", err, m.c.outside.Places)
	}
	check(t, m.add(d.Code(), "PC-HOME"))
	pc := &outsider{m: m, Device: d}
	line := pc.connects()
	if _, err := d.Status(); err != nil { // so it knows its name
		t.Fatal(err)
	}
	ctx, end := context.WithCancel(t.Context())
	defer end()
	go d.Serve(ctx, pc.way(), func() {}, func(string) {})
	m.isThere("PC-HOME")
	m.until("the app shows that it is outside", func() bool {
		return m.c.outsideNow()[m.c.device(func(d *device) bool { return d.Name == "PC-HOME" }).ID]
	})
	if a, b := m.find(boss, "PC-HOME"), m.find(boss, "SRV-INSIDE"); !a.Outside || a.Blocked != 0 || b.Outside {
		t.Errorf("%+v %+v", a, b)
	}
	if x := how(); time.Since(time.Unix(x.Last, 0)) > time.Minute {
		t.Error("nobody has come through:", x)
	}

	// Each has its own place, and the relay takes only the certificate of the very computer.
	s, _, err := inside.Tunnel(true)
	check(t, err)
	own, _, err := d.Tunnel(false)
	check(t, err)
	if s.Addr == own.Addr || s.Shared == own.Shared || len(m.c.outside.Places) != 2 {
		t.Error("two computers in one place")
	}
	if x, _, err := inside.Tunnel(false); err != nil || x != s {
		t.Error("another place without a reason:", err)
	}
	if x, _, err := inside.Tunnel(true); err != nil || x.Shared == s.Shared || len(m.c.outside.Places) != 2 {
		t.Error("whoever doesn't get through needs a new place, in case its clock was wrong:", err)
	}
	if x := m.find(boss, "SRV-INSIDE"); x.Blocked == 0 {
		t.Error("nobody hears that its network blocks the tunnel")
	}
	m.c.mu.Lock()
	m.c.device(func(d *device) bool { return d.Name == "SRV-INSIDE" }).blockedAt -= 600
	m.c.mu.Unlock()
	if x := m.find(boss, "SRV-INSIDE"); x.Blocked != 0 {
		t.Error("it hasn't said so for ten minutes")
	}
	w, err := inside.Way()
	check(t, err)
	w.Dial = pc.tunnel.DialContext
	if c, err := w.ToControl(t.Context()); err == nil {
		c.Close()
		t.Error("another computer comes through its tunnel")
	}

	// The same place after a new start, and what goes through the tunnel hasn't ended.
	open := pc.raw()
	m.stop()
	m.start()
	m.until("both are back", func() bool { return len(m.c.relay.has) == 1 && len(m.c.tunnel.has) == 1 })
	open()
	d.Ask = client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask")
	inside.Ask = d.Ask
	line = pc.connects()
	if again, _, err := d.Tunnel(false); err != nil || again != own {
		t.Error(err)
	}
	ask, boss = m.panel(petra), m.boss()
	m.takeOut("PC-HOME")
	m.until("its place is gone", func() bool { return len(m.c.tunnel.devices) == 1 })
	if answers(line) == nil {
		t.Error("a removed computer is still connected")
	}
	if _, _, err := d.Tunnel(false); err == nil {
		t.Error("a removed computer gets a place")
	}

	// Off closes the port and forgets the secrets, also as root on the server.
	if text, code := m.c.run([]string{"outside", "off"}); code != 0 {
		t.Error(text)
	}
	if text, code := m.c.run([]string{"outside", "on"}); code == 0 || m.c.outside.On {
		t.Error("root opens the port:", text)
	}
	check(t, ask("POST", "/switch/outside", papers.SetOutside{Address: port.String()}, nil)) // it is off already
	m.until("the port is closed", func() bool { return len(m.c.tunnel.has)+len(m.c.tunnel.copies) == 0 })
	if _, _, err := inside.Tunnel(false); err == nil || err.Error() != "not-outside" {
		t.Error(err)
	}
	check(t, ask("POST", "/switch/outside", papers.SetOutside{On: true, Address: port.String()}, nil))
	m.until("the port is open again", func() bool { return len(m.c.tunnel.has) == 1 })
	if again, _, err := inside.Tunnel(false); err != nil || again.Shared == s.Shared {
		t.Error("the secret from before:", err)
	}
}

// A server that has only a public IP address: one click switches it on, with the port for the internet. Then apps and computers come through
// the tunnel, each with its own place, and the private port isn't open anywhere.
func TestOnlyPublicAddress(t *testing.T) {
	m := newMachine(t)
	m.c.raise = func() error { m.c.guardRelay(0); return nil }
	free := freeSpace
	freeSpace = func(string) (int64, error) { return 30 << 30, nil }
	defer func() { freeSpace = free }()
	told, petra := m.tells(), remotehook.Caller{Person: "u9", Username: "petra", Admin: true}
	m.panel(petra) // sets what the proxy needs
	web := m.web(petra)
	ask := func(method, path string, body, answer any) error {
		return client.Call(&http.Client{Transport: proxied{"203.0.113.9", "https://198.51.100.1"}}, method, web+path, body, answer)
	}
	var x papers.Switch
	check(t, ask("GET", "/switch", nil, &x))
	if !x.Internet {
		t.Error("the page doesn't propose the port for somebody who comes over the internet")
	}
	check(t, m.panel(petra)("GET", "/switch", nil, &x))
	if len(x.Found) > 0 && x.Internet {
		t.Error("the page proposes the port for somebody in this network")
	}
	refused(t, papers.CodeNotReady, ask("POST", "/switch/on", papers.SwitchOn{Port: 7443}, nil))
	m.c.wall.outside = "iptables is broken"
	refused(t, papers.CodeNotReady, ask("POST", "/switch/on", papers.SwitchOn{Port: 7443, Outside: true}, nil))
	if m.c.wall.outside = ""; m.c.setup != nil {
		t.Fatal("it was switched on without the port that it needs")
	}
	check(t, ask("POST", "/switch/on", papers.SwitchOn{Port: 7443, Outside: true}, nil))
	if s := told.one(t, "Computers outside can connect now"); !strings.Contains(s, "petra") || !strings.Contains(s, "198.51.100.1:51850") {
		t.Error(s)
	}
	if o := m.c.outside; !o.On || o.Address != "198.51.100.1:51850" || len(m.c.setup.Listen) != 0 {
		t.Errorf("%+v %+v", o, m.c.setup.Listen)
	}
	check(t, ask("GET", "/switch", nil, &x))
	if x.State != papers.StateSetup || !x.Outside.On || len(x.Addresses) != 0 {
		t.Errorf("%+v", x)
	}

	// Off, and on again without that tick: the port stays closed from the first moment on. If that can't be stored, nothing is switched on.
	check(t, ask("POST", "/switch/off", nil, nil))
	check(t, m.panel(petra)("GET", "/switch", nil, &x))
	if !x.Internet {
		t.Error("the page forgets that the port was open")
	}
	m.c.raise = func() error {
		if m.c.outside.On {
			t.Error("the port may open at the start, although nobody wants it")
		}
		m.c.guardRelay(0)
		return nil
	}
	file := filepath.Join(m.c.host.State, fileOutside)
	check(t, os.Rename(file, file+".kept"))
	check(t, os.MkdirAll(filepath.Join(file, "in the way"), 0o700))
	inside := papers.SwitchOn{Addresses: x.Found[:1], Port: 7443}
	refused(t, papers.CodeNotReady, ask("POST", "/switch/on", inside, nil))
	if !m.c.off {
		t.Error("it is on, although nobody could store that the port stays closed")
	}
	check(t, os.RemoveAll(file))
	check(t, ask("POST", "/switch/on", inside, nil))
	var stored outside
	load(m.c.host.State, fileOutside, &stored)
	if m.c.outside.On || stored.On {
		t.Error("the port opens although nobody wants it")
	}
	// And with it everybody hears of it again.
	check(t, ask("POST", "/switch/off", nil, nil))
	m.c.raise = func() error { m.c.guardRelay(0); return nil }
	told.one(t, "Remote management was switched off")
	check(t, ask("POST", "/switch/on", papers.SwitchOn{Port: 7443, Outside: true}, nil))
	told.one(t, "Computers outside can connect now")
	// If the machine can't be prepared, the choice was heard all the same, and a later try in the background opens no port.
	check(t, ask("POST", "/switch/off", nil, nil))
	told.one(t, "Remote management was switched off")
	m.c.raise = func() error { return errors.New("the disk is full") }
	refused(t, papers.CodeNotReady, ask("POST", "/switch/on", papers.SwitchOn{Port: 7443, Outside: true}, nil))
	if s := told.one(t, "Computers outside can connect now"); !strings.Contains(s, "petra") {
		t.Error(s)
	}
	m.c.raise = func() error { m.c.guardRelay(0); return nil }
	m.c.until(m.c.raise)
	stored = outside{}
	load(m.c.host.State, fileOutside, &stored)
	if m.c.outside.On || stored.On {
		t.Error("a later try in the background opens the port")
	}
	check(t, ask("POST", "/switch/off", nil, nil))
	check(t, ask("POST", "/switch/on", papers.SwitchOn{Port: 7443, Outside: true}, nil))
	told.one(t, "Computers outside can connect now")

	m.on()
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.until("the tunnel has its port, and the relay none", func() bool { return len(m.c.tunnel.has) == 1 && m.c.relayStands() })
	if text, code := m.c.status(); code != 0 {
		t.Error(text)
	}
	m.agent("SRV-ONE", faketarget.NewKey())
	boss, key := m.boss(), newKey()
	check(t, boss.Call("POST", "/v1/app/people/u3/invite", nil, nil))
	carla := m.enters("u3", softkey.Token{Key: softkey.New(m.maker)}, key)
	m.lets(carla, false, text.SessionTerminal)
	s, _, _ := m.work(carla, "SRV-ONE")
	says(t, s, "top secret")

	// Where a new computer comes from says something only if there is a local network or a VPN.
	m.joined("PC-NEW")
	home, listen := []netip.Addr{netip.MustParseAddr("192.168.1.10")}, m.c.setup.Listen
	for _, x := range []struct {
		cards, chosen []netip.Addr
		vpn           []string
		noLocal       bool
	}{{nil, nil, nil, true}, {home, nil, nil, false}, {home, home, nil, false}, {nil, home, nil, false}, {nil, nil, []string{"lo"}, false}} {
		m.c.mu.Lock()
		m.c.cards, m.c.setup.Listen, *m.vpn.names = func() []netip.Addr { return x.cards }, x.chosen, x.vpn
		m.c.mu.Unlock()
		var waits []papers.WaitingDevice
		check(t, boss.Call("GET", "/v1/app/waiting", nil, &waits))
		if len(waits) != 1 || waits[0].NoLocal != x.noLocal || waits[0].Outside {
			t.Errorf("%+v: %+v", x, waits)
		}
	}
	m.c.mu.Lock()
	m.c.cards, m.c.setup.Listen, *m.vpn.names = m.c.ownAddresses, listen, nil
	m.c.mu.Unlock()
	if len(m.c.relay.has) != 0 || len(m.c.outside.Places) < 4 {
		t.Error(m.c.relay.has, len(m.c.outside.Places))
	}

	// An app gets only its own place, and none that belongs to somebody else.
	who := m.who("u3")
	post := client.Post(http.DefaultClient, m.web(who)+"/app/tunnel")
	ask1 := func(key sign.Key, person string, private tunnel.Key, spoil func(*text.QuestionAppTunnel)) error {
		q := text.QuestionAppTunnel{MainKey: &boss.List.MainKey, Person: person, Installation: who.Installation}
		q.Public, _ = key.Public()
		open, err := lock.NewKey()
		check(t, err)
		q.HPKE, q.WireGuard = lock.Public(open), text.WireGuardKey(private.Public())
		rand.Read(q.Random[:])
		asker, err := text.Sum(text.KeyApp{MainKey: boss.List.MainKey, Keys: q.Public})
		check(t, err)
		q.Proof, err = tunnel.Prove(private, m.c.keys.List.Tunnel, asker, q.Random)
		check(t, err)
		spoil(&q)
		signed, err := key.Sign(q)
		check(t, err)
		b, err := post(signed)
		if err != nil {
			return err
		}
		a, err := text.Read[text.AnswerTunnel](b.Text)
		check(t, err)
		if a.Tunnel == nil {
			return errors.New(a.Result)
		}
		return nil
	}
	outside := func(key sign.Key, person string, spoil func(*text.QuestionAppTunnel)) error {
		return ask1(key, person, tunnel.NewPrivateKey(), spoil)
	}
	same := func(*text.QuestionAppTunnel) {}
	if err := outside(newKey(), "u3", same); err == nil || err.Error() != "not-accepted" {
		t.Error("with other keys than its certificate has:", err)
	}
	if err := outside(annaKey, "u0", same); err == nil || err.Error() != "not-accepted" {
		t.Error("for somebody else:", err)
	}
	check(t, outside(key, "u3", same))

	// Nobody takes the place of a computer with its key, neither one that has a place already nor one that comes later.
	d := m.joined("PC-LATER")
	check(t, m.add(d.Code(), "PC-LATER"))
	for _, whose := range []text.WireGuardKey{m.c.device(func(d *device) bool { return d.Name == "SRV-ONE" }).keys.WireGuard, d.Keys.WireGuard} {
		if err := outside(key, "u3", func(q *text.QuestionAppTunnel) { q.WireGuard = whose }); err == nil || err.Error() != "not-accepted" {
			t.Error("an app names the key of a computer:", err)
		}
	}
	if err := outside(key, "u3", func(q *text.QuestionAppTunnel) { q.Proof[0]++ }); err == nil || err.Error() != "not-accepted" {
		t.Error("an app with a key that it doesn't have:", err)
	}
	// Even if one had got there, the computer wins.
	m.c.mu.Lock()
	id := m.c.setup.Apps[slices.IndexFunc(m.c.setup.Apps, func(a app) bool { return a.Person == "u3" })].ID
	m.c.outside.Places = append(slices.DeleteFunc(m.c.outside.Places, func(p tunnel.Device) bool { return p.ID == id }), tunnel.NewDevice(id, d.Keys))
	m.c.mu.Unlock()
	_, _, err := d.Tunnel(false)
	check(t, err)
	if slices.ContainsFunc(m.c.outside.Places, func(p tunnel.Device) bool { return p.ID == id }) {
		t.Error("two with the same key")
	}
	check(t, outside(key, "u3", same))
	// Neither does one computer take the place of another: not at joining, and without the private key not at the tunnel either.
	thief, err := client.NewDevice(m.line(), "PC-THIEF", client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask"))
	check(t, err)
	there := func(name string) *device { return m.c.device(func(d *device) bool { return d.Name == name }) }
	m.c.mu.Lock()
	there("PC-LATER").keys.WireGuard = thief.Keys.WireGuard
	m.c.mu.Unlock()
	if said, err := thief.Join(); err == nil || !strings.Contains(err.Error(), errTunnelKey.Error()) {
		t.Error("a computer joins with the tunnel key of another one:", said, err)
	}
	m.c.mu.Lock()
	there("PC-LATER").keys.WireGuard = d.Keys.WireGuard
	m.c.mu.Unlock()
	if said, err := thief.Join(); err != nil || said != waiting {
		t.Fatal(said, err)
	}
	check(t, m.add(thief.Code(), "PC-THIEF"))
	m.c.mu.Lock()
	x1 := there("PC-THIEF")
	x1.keys.WireGuard = d.Keys.WireGuard // as if it had got in with it all the same
	m.c.mu.Unlock()
	if _, _, err := thief.Tunnel(false); err == nil {
		t.Error("a place for the key of another computer, without a proof")
	}
	m.c.mu.Lock()
	if _, err := m.c.place(x1.ID, x1.keys); err == nil {
		t.Error("a computer throws out another one")
	}
	m.c.mu.Unlock()
	if _, _, err := d.Tunnel(false); err != nil {
		t.Error("the right one has lost its place:", err)
	}

	// Whoever isn't signed in any more loses the place.
	m.c.mu.Lock()
	i := slices.IndexFunc(m.c.setup.Apps, func(a app) bool { return a.Person == "u3" })
	here := func() bool { return slices.ContainsFunc(m.c.tunnel.devices, func(d tunnel.Device) bool { return d.ID == id }) }
	was := here()
	m.c.setup.Apps[i].Until = time.Now().Unix() - 1
	m.c.mu.Unlock()
	m.c.check()
	if m.c.mu.Lock(); !was || here() {
		t.Error("its place: before", was, "after", here())
	}
	m.c.mu.Unlock()
}

// Without the firewall rules there is no port for the tunnel, and only that one is missing. A port that is open closes when they are lost.
// A company without a permit whose VPN has a domain: computers outside look for the tunnel at the IP address that their installer carries.
func TestTunnelAtTheInstallersAddress(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.c.mu.Lock()
	m.c.outside, m.c.permit, m.c.installers.Address = outside{}, permit{}, "https://vpn.example.com"
	m.c.mu.Unlock()
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.until("the relay has its port", func() bool { return len(m.c.relay.has) == 1 && m.c.tunnel.conn != nil })
	boss := m.boss()
	n := papers.NewInstaller{Group: boss.List.Groups[0].ID, Computers: 3, Days: 7, Outside: true, Address: "https://vpn.example.com"}
	refused(t, papers.CodeNeedsPermit, boss.Call("POST", "/v1/app/installers", n, nil))
	n.Address = "https://198.51.100.1"
	check(t, boss.Call("POST", "/v1/app/installers", n, nil))
	var x papers.Outside
	check(t, boss.Call("GET", "/v1/app/outside", nil, &x))
	if !x.On || x.Address != fmt.Sprintf("198.51.100.1:%d", papers.TunnelPort) {
		t.Errorf("%+v", x)
	}
}

func TestNoRulesNoTunnel(t *testing.T) {
	m := newMachine(t)
	broken := true
	m.c.wall.set = func(user int, _ uint16, _ bool) (int, error) {
		if broken && user == tunnelUser {
			return 0, errors.New("iptables is broken")
		}
		return 0, nil
	}
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.until("the relay has its port", func() bool { return len(m.c.relay.has) == 1 && m.c.tunnel.conn != nil })
	if x := m.c.aboutOutside(""); x.Ready || !strings.Contains(x.Lacks, "iptables is broken") || len(m.c.tunnel.has) != 0 {
		t.Errorf("%+v", x)
	}
	if text, code := m.c.status(); code != 1 || !strings.Contains(text, "Computers outside can't connect: the firewall rules") {
		t.Error(code, text)
	}
	m.c.failed = "something else is wrong"
	if text, code := m.c.run([]string{"outside", "off"}); code != 0 || m.c.outside.On {
		t.Error("it can't be closed while remote management is paused:", text)
	}
	m.c.failed, m.c.outside.On = "", true
	broken = false
	m.c.guardRelay(0)
	m.bothReady()
	m.until("the tunnel knows that there is nobody yet", func() bool { return m.c.tunnel.devices != nil }) // or it would hear it for ever
	broken = true
	m.c.guardRelay(0)
	m.until("the port is closed", func() bool { return len(m.c.tunnel.has) == 0 && len(m.c.relay.has) == 1 })

	// Control has just started, and nobody has looked at the rules yet.
	m.c.mu.Lock()
	m.c.wall.stands, m.c.wall.outside = false, ""
	m.c.mu.Unlock()
	m.c.check()
	time.Sleep(300 * time.Millisecond)
	if m.c.mu.Lock(); len(m.c.tunnel.has) != 0 {
		t.Error("a port before the rules")
	}
	m.c.mu.Unlock()
}

// In Docker only the host can open the port. The guard says which one it is, and that it holds back the tunnel.
func TestOutsideInDocker(t *testing.T) {
	c := New("config.yaml", nil, nil)
	c.vpn = fakeVPN{names: &[]string{}}
	c.host.Containers, c.relay.user, c.host.State = true, relayUser, t.TempDir()
	c.wall.set, c.wall.find = func(int, uint16, bool) (int, error) { return 0, nil }, func() ([]netip.Addr, error) { return nil, nil }
	c.setup = &setup{Port: 7443, TunnelPort: papers.TunnelPort}
	at := "192.168.1.9:7443"
	guard := func(port string) {
		path := filepath.Join(t.TempDir(), "s")
		l, err := local.Listen(path)
		check(t, err)
		defer l.Close()
		other, err := local.Dial(path)
		check(t, err)
		defer other.Close()
		conn, err := l.Accept()
		check(t, err)
		defer conn.Close()
		c.guardSays(conn, local.Message{Do: "guard", Args: []string{at, port}})
	}
	guard("0")
	if x := c.aboutOutside(""); x.Ready || !strings.Contains(x.Lacks, "sudo proidentity remote outside") {
		t.Errorf("%+v", x)
	}
	guard("51999")
	if x := c.aboutOutside(""); !x.Ready || x.Port != 51999 || x.To != "192.168.1.9" {
		t.Errorf("%+v", x)
	}
	at = "127.0.0.1:7443" // a server that has only a public IP address
	guard("51850")
	if x := c.aboutOutside(""); !x.Ready || x.To != "" || len(c.relayAddresses()) != 0 {
		t.Errorf("%+v %v", x, c.relayAddresses())
	}
}

// A stranger on the internet hears from port 443 the same on a server on which remote management is on as on one on which it is off.
func TestSilence(t *testing.T) {
	m := startAll(t)
	m.gives("0.9.3", nil)
	d := m.joined("PC")
	other, err := client.NewDevice(m.line(), "PC", nil)
	check(t, err)
	other.Keys.MainKey[0]++ // for another server
	var question []byte
	d.Ask = func(q text.Signed) (text.Signed, error) {
		question, _ = json.Marshal(q)
		return q, errors.New("only to have one")
	}
	_, _ = d.Status()
	foreign, err := text.Bytes(text.QuestionStatus{QuestionHead: text.QuestionHead{MainKey: other.Keys.MainKey, Keys: text.Hash{1}, Random: text.Random{1}}, AgentVersion: "0.9.3"})
	check(t, err)
	strange, _ := json.Marshal(text.Signed{Text: foreign})
	web := m.web(remotehook.Caller{})
	hears := func() (list []string) {
		say := func(method, path string, body []byte) {
			q, err := http.NewRequest(method, web+path, bytes.NewReader(body))
			check(t, err)
			r, err := http.DefaultClient.Do(q)
			check(t, err)
			defer r.Body.Close()
			b, _ := io.ReadAll(r.Body)
			r.Header.Del("Date")
			head, _ := json.Marshal(r.Header)
			list = append(list, strings.Join([]string{method, path, r.Status, string(head), string(b)}, " "))
		}
		for _, path := range []string{"/agent/server", "/agent/server?key=0000-0000-0000-0000-0000-0000-0000-0000", "/agent/release", "/agent/install", "/agent/install?system=windows",
			"/agent/program", "/agent/program?system=linux-amd64", "/agent/program?system=x", "/agent/ask", "/agent/steps"} {
			say("GET", path, nil)
		}
		for _, path := range []string{"/agent/ask", "/agent/steps"} {
			for _, body := range [][]byte{nil, []byte("{"), []byte("{}"), []byte(`{"text":"AAAA"}`), strange, bytes.Repeat([]byte("x"), maxQuestion+1)} {
				say("POST", path, body)
			}
		}
		return list
	}
	on := hears()
	if text, code := m.c.run([]string{"off"}); code != 0 {
		t.Fatal(text)
	}
	for i, off := range hears() {
		if on[i] != off {
			t.Errorf("on:  %.300s\noff: %.300s", on[i], off)
		}
	}
	if len(question) == 0 {
		t.Fatal("no question")
	}
}

// Of strangers only four are looked at in the same moment. A computer that is known here has its own place.
func TestManyStrangers(t *testing.T) {
	m := startAll(t)
	d := m.connected("SRV-ONE")
	stranger, err := client.NewDevice(m.line(), "PC", client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask"))
	check(t, err)
	for range mostStrangers {
		m.c.strangers <- struct{}{}
	}
	_, err = stranger.Join()
	refused(t, papers.CodeLimit, err)
	if said, err := d.Status(); err != nil || said != accepted {
		t.Error(said, err)
	}
	<-m.c.strangers
	if said, err := stranger.Join(); err != nil || said != waiting {
		t.Error(said, err)
	}
}

// With all places taken, a new computer gets that of the one that nobody has seen for the longest time.
func TestPlacesRunOut(t *testing.T) {
	m := startAll(t)
	d := m.connected("SRV-ONE")
	m.c.mu.Lock()
	for i := range mostOutside {
		id := text.ID{9, byte(i), byte(i >> 8)}
		m.c.setup.Agents = append(m.c.setup.Agents, &device{ID: id, State: accepted, LastSeen: int64(1000 + (i+500)%mostOutside), sum: text.Hash{9, byte(i), byte(i >> 8)}})
		m.c.outside.Places = append(m.c.outside.Places, tunnel.NewDevice(id, text.KeyAgent{WireGuard: text.WireGuardKey{9, byte(i), byte(i >> 8)}}))
	}
	m.c.mu.Unlock()
	_, _, err := d.Tunnel(false)
	check(t, err)
	m.c.mu.Lock()
	defer m.c.mu.Unlock()
	if gone := 500; len(m.c.outside.Places) != mostOutside || slices.ContainsFunc(m.c.outside.Places, func(p tunnel.Device) bool { return p.ID == text.ID{9, byte(gone), byte(gone >> 8)} }) {
		t.Error(len(m.c.outside.Places), "places, or another one had to go")
	}
}
