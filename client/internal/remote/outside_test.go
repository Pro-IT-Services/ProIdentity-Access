package remote

import (
	"io"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/tunnel"
)

// tunnels are the server's way for apps outside: a real tunnel in front of the relay.
type tunnels struct {
	srv     *tunnel.Server
	address string // where the app is told to look for it
	places  []tunnel.Device
	asked   int
}

func (s *standIn) opensTunnel() *tunnels {
	s.t.Helper()
	c := must(net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}))
	x := &tunnels{address: c.LocalAddr().String()}
	x.srv = must(tunnel.NewServer(tunnel.ServerConfig{Private: tunnel.Key(s.Tunnel), Bind: tunnel.NewSocketBind(c), Addr: tunnel.Inner, Port: 7443, Handle: func(_ text.ID, c net.Conn) {
		relay, err := net.Dial("tcp", s.Address)
		if err != nil {
			return
		}
		go func() { _, _ = io.Copy(c, relay); c.Close() }()
		_, _ = io.Copy(relay, c)
		relay.Close()
	}}))
	s.t.Cleanup(func() { x.srv.Close(); c.Close() })
	return x
}

func (s *standIn) askTunnel(w http.ResponseWriter, r *http.Request) {
	signed, ok := got[text.Signed](w, r)
	if !ok {
		return
	}
	q, keys, err := papers.OpenAppTunnel(s.Working.MainKey, signed)
	who := whoIsAsking(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	a := text.AnswerTunnel{AnswerHead: text.AnswerHead{MainKey: s.Working.MainKey, Keys: keys, Random: q.Random, Time: uint64(time.Now().Unix()), Result: "not-outside"}}
	for id, x := range s.apps {
		if err != nil || !tunnel.Proven(tunnel.Key(s.Tunnel), q.WireGuard, keys, q.Random, q.Proof) || q.Person != who.ID || q.Installation != installation || x.keys != keys || s.tunnels == nil {
			continue
		}
		t := s.tunnels
		t.asked++
		k := text.KeyAgent{MainKey: s.Working.MainKey, Keys: q.Public, HPKE: q.HPKE, WireGuard: q.WireGuard}
		t.places = append(slices.DeleteFunc(t.places, func(p tunnel.Device) bool { return p.ID == id }), tunnel.NewDevice(id, k))
		if err := t.srv.SetDevices(t.places); err != nil {
			s.t.Error(err)
		}
		a.Result, a.Tunnel = "ok", must(tunnel.Give(s.Working.List.Control, k, t.places[len(t.places)-1], t.address, 7443))
	}
	answer(w, must(must(s.Private.Settings.Key()).Sign(a)))
}

func (x *tunnels) conns() (n int) {
	list, _ := x.srv.States()
	for _, d := range list {
		n += d.Conns
	}
	return n
}

// An app at home, or a server with only a public address: nobody answers at the private port, so link and terminal come through the tunnel.
func TestAppOutside(t *testing.T) {
	defer func(a, b time.Duration) { insideTime, tunnelTime = a, b }(insideTime, tunnelTime)
	insideTime, tunnelTime = 500*time.Millisecond, 2*time.Second
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "Debian GNU/Linux 12 (bookworm)", true)
	s.private = "127.0.0.1:1"
	a := s.newApp(t, "anna")
	if err := a.ServerCompared(must(a.State()).Code); err != nil {
		t.Fatal(err)
	}

	if _, err := a.Devices(); code(err) != codeRelay {
		t.Fatal("while the port for computers outside is closed:", err)
	}
	// With the VPN of this server connected, "connect your VPN" would be wrong.
	inVPN := true
	a.host.InVPN = func() bool { return inVPN }
	if _, err := a.Devices(); code(err) != codeBlocked {
		t.Fatal("the VPN is connected, and something blocks the port:", err)
	}
	may := s.Status.Permissions
	s.Status.Permissions = nil
	if _, err := a.Devices(); code(err) != codeShut {
		t.Fatal("the VPN is connected, and this person has no right any more:", err)
	}
	s.Status.Permissions = may
	x := s.opensTunnel()
	s.mu.Lock()
	s.tunnels = x
	s.mu.Unlock()
	silent := must(net.ListenPacket("udp4", "127.0.0.1:0")) // a firewall in front of the port
	inVPN = false
	right := x.address
	x.address = silent.LocalAddr().String()
	if _, err := a.Devices(); code(err) != codeTunnel {
		t.Fatal("while a firewall blocks the port:", err)
	}
	inVPN = true
	if _, err := a.Devices(); code(err) != codeBlocked {
		t.Fatal("a firewall blocks both ports, and the VPN is connected:", err)
	}
	inVPN = false
	silent.Close()
	x.address = "vpn.example.net:51850" // no permit names this one, and a computer wouldn't go there either
	if _, err := a.Devices(); code(err) != papers.CodeNeedsPermit {
		t.Fatal("a domain without a permit:", err)
	}
	x.address = right

	if list := a.devices(t); len(list) != 1 || x.conns() != 1 {
		t.Fatal(list, x.conns(), "connections through the tunnel")
	}
	id := a.terminal(t, d)
	if x.conns() != 2 {
		t.Error("the terminal doesn't come through the tunnel")
	}
	asked := x.asked

	// A new link takes the tunnel that is there, and the terminal goes on.
	breaks := func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.dropLocked(a.link)
	}
	breaks()
	a.devices(t)
	a.input(t, id, "echo still-there\r", "still-there")
	if x.asked != asked {
		t.Error("a second tunnel, although the first one works")
	}

	// The server has forgotten this app's place: it gets a new one by itself.
	if err := x.srv.SetDevices(nil); err != nil {
		t.Fatal(err)
	}
	breaks()
	a.devices(t)
	if x.asked != asked+1 {
		t.Error(x.asked-asked, "questions for a new place")
	}
	a.SignedOut()
	if a.outside != nil {
		t.Error("the tunnel stays after signing out")
	}
}
