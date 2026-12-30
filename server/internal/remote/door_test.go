//go:build linux && lab

package remote

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// forged writes such headers as a web proxy does.
type forged struct {
	http.RoundTripper
	write func(http.Header)
}

func (f forged) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	f.write(r.Header)
	return f.RoundTripper.RoundTrip(r)
}

const localNet = "192.168.50.2" // the tests run in a network of their own with this address

func needsLocalNet(t *testing.T) {
	l, err := net.Listen("tcp", localNet+":0")
	if err != nil {
		t.Skip("no address in a local network here")
	}
	l.Close()
}

// inTheLocalNetwork is a server with real relay and a chosen address.
func inTheLocalNetwork(t *testing.T) (m *machine, at string, web *http.Client) {
	needsLocalNet(t)
	m = newMachine(t)
	m.on(localNet)
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	m.c.mu.Lock()
	defer m.c.mu.Unlock()
	return m, m.c.local()[0], &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}}
}

// Whoever has no certificate yet reaches at the private port what everybody reaches on 443, and nothing of the panel. The server proves itself first.
func TestLocalPlace(t *testing.T) {
	t.Setenv("PROIDENTITY_TRUSTED_PROXIES", localNet) // the proxy of the web address may stand here, too
	m, at, web := inTheLocalNetwork(t)
	from := 0
	web.Transport = forged{web.Transport, func(h http.Header) {
		from++
		for _, name := range []string{"X-Forwarded-For", "X-Real-IP"} {
			h.Set(name, fmt.Sprintf("192.168.7.%d", from%250+1))
		}
		h.Set("Forwarded", "for=192.168.8.1")
	}}
	if !strings.HasPrefix(at, localNet+":") {
		t.Fatal(at)
	}
	base := "https://" + at
	get := func(path string) (*http.Response, []byte) {
		t.Helper()
		r, err := web.Get(base + path)
		check(t, err)
		defer r.Body.Close()
		b, err := io.ReadAll(r.Body)
		check(t, err)
		return r, b
	}
	code, err := papers.LineCode(papers.NewJoinCode(), m.c.keys.server.MainKey, text.ID{})
	check(t, err)
	random := text.Random{7}
	query, err := papers.HereQuery(code, random)
	check(t, err)
	r, b := get("/api/v1/remote/agent/here" + query)
	var h papers.Here
	check(t, json.Unmarshal(b, &h))
	w, err := h.Working()
	check(t, err)
	sum, err := text.Sum(text.KeyMain{Keys: m.c.keys.server.MainKey})
	check(t, err)
	check(t, papers.OpenHere(w, text.ListCode(sum), random, h, sha256.Sum256(r.TLS.PeerCertificates[0].Raw)))

	stranger, err := papers.HereQuery(strings.Replace(code, code[20:24], "0000", 1), random)
	check(t, err)
	for _, path := range []string{"/api/v1/remote/agent/here" + stranger, "/api/v1/remote/agent/here", "/api/v1/remote/agent/server?key=0", "/api/v1/remote/status", "/api/v1/remote/switch", "/api/v1/remote/installers",
		"/api/v1/remote/app/certificate", "/api/v1/info", "/api/v1/auth/login", "/v1/app/devices", "/v1/agent/events", "/", "/index.html"} {
		if r, b := get(path); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d %.200s", path, r.StatusCode, b)
		}
	}
	m.gives("0.9.3", map[string][]byte{"unix-setup": []byte("the script")})
	if _, b := get("/api/v1/remote/agent/install"); string(b) != "the script" {
		t.Errorf("the script: %.200s", b)
	}

	// A new computer comes this way, and the server knows from where.
	d, err := client.NewDevice(m.line(), "PC-1", client.Post(web, base+"/api/v1/remote/agent/ask"))
	check(t, err)
	if said, err := d.Join(); err != nil || said != waiting {
		t.Fatal(said, err)
	}
	if x := m.c.device(func(d *device) bool { return d.Computer == "PC-1" }); x == nil || x.Address != localNet {
		t.Errorf("%+v", x)
	}

	// Each sender has the limits of 443.
	for path, most := range map[string]int{"here" + query: 60, "server": 300, "release": 300, "install?system=windows": 300} {
		answers := 0
		for range most + 50 {
			if r, _ := get("/api/v1/remote/agent/" + path); r.StatusCode != http.StatusTooManyRequests {
				answers++
			}
		}
		if answers > most {
			t.Errorf("%.10s: one sender asks as often as he likes", path)
		}
	}
	check(t, m.c.switchOff(store.Event{}))
	web.CloseIdleConnections()
	if r, err := web.Get(base + "/api/v1/remote/agent/install"); err == nil {
		t.Error("switched off, it still answers:", r.Status)
	}
	m.c.mu.Lock()
	defer m.c.mu.Unlock()
	if m.c.local() != nil {
		t.Error("switched off, installers still name it")
	}
}

// asks sends a question over HTTP/2 and reads nothing. room is how many bytes of the answer the server may send.
func asks(t *testing.T, c net.Conn, path string, room uint32) net.Conn {
	t.Helper()
	t.Cleanup(func() { c.Close() })
	var head []byte
	for _, h := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "x"}, {":path", path}} {
		head = append(append(head, 0, byte(len(h[0]))), h[0]...)
		head = append(append(head, byte(len(h[1]))), h[1]...)
	}
	frame := func(kind, flags byte, stream uint32, b ...byte) []byte {
		return append(binary.BigEndian.AppendUint32([]byte{0, 0, byte(len(b)), kind, flags}, stream), b...)
	}
	const settings, headers, more, window = 4, 1, 8, 4
	all := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), frame(settings, 0, 0, binary.BigEndian.AppendUint32([]byte{0, window}, room)...)...)
	if room > 0 {
		all = append(all, frame(more, 0, 0, binary.BigEndian.AppendUint32(nil, room)...)...)
	}
	_, err := c.Write(append(all, frame(headers, 5, 1, head...)...))
	check(t, err)
	return c
}

func opens(t *testing.T, at, protocol string) net.Conn {
	t.Helper()
	c, err := tls.Dial("tcp", at, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{protocol}})
	check(t, err)
	t.Cleanup(func() { c.Close() })
	return c
}

// Whoever takes no byte of his answer holds nobody else, wherever he asks.
func TestNobodyHoldsTheOthers(t *testing.T) {
	m, at, _ := inTheLocalNetwork(t)
	boss := m.boss()
	code, err := papers.LineCode(papers.NewJoinCode(), m.c.keys.server.MainKey, text.ID{})
	check(t, err)
	query, err := papers.ServerQuery(code)
	check(t, err)
	r := chi.NewRouter()
	r.Route("/api/v1", func(r chi.Router) {
		m.c.Routes(r, r, func(*http.Request) remotehook.Caller { return m.who("u0") })
	})
	web := httptest.NewUnstartedServer(r)
	web.EnableHTTP2 = true
	web.StartTLS()
	t.Cleanup(web.Close)
	own, err := boss.Way().ToControl(t.Context())
	check(t, err)
	for _, x := range []struct {
		what, path string
		c          net.Conn
	}{
		{"over a link", "/v1/app/status", own},
		{"at the local place", "/api/v1/remote/agent/server" + query, opens(t, at, "h2")},
		{"on 443", "/api/v1/remote/agent/server" + query, opens(t, web.Listener.Addr().String(), "h2")},
		{"on 443, signed in", "/api/v1/remote/status", opens(t, web.Listener.Addr().String(), "h2")},
	} {
		asks(t, x.c, x.path, 0)
		time.Sleep(500 * time.Millisecond)
		said := make(chan error, 1)
		go func() { said <- boss.Call("GET", "/v1/app/devices", nil, &[]papers.Device{}) }()
		select {
		case err := <-said:
			check(t, err)
		case <-time.After(3 * time.Second):
			t.Errorf("%s: somebody who takes nothing holds everybody", x.what)
			x.c.Close()
			<-said
		}
	}
}

// At the local place nobody waits for ever for somebody who takes nothing. Whoever takes a file slowly gets all of it.
func TestTakesNothing(t *testing.T) {
	before := takeTime
	t.Cleanup(func() { takeTime = before })
	takeTime = 500 * time.Millisecond
	m, at, _ := inTheLocalNetwork(t)
	program := strings.Repeat("the program ", 4<<20)
	m.gives("0.9.3", map[string][]byte{"linux-amd64": []byte(program)})
	const path = "/api/v1/remote/agent/program?system=linux-amd64"
	line := []byte("GET " + path + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	one, slow := opens(t, at, "http/1.1"), opens(t, at, "http/1.1")
	_, err := one.Write(line)
	check(t, err)
	stuck := map[string]net.Conn{"HTTP/1.1": one, "HTTP/2 without room": asks(t, opens(t, at, "h2"), path, 0), "HTTP/2": asks(t, opens(t, at, "h2"), path, 1<<30)}
	_, err = slow.Write(line)
	check(t, err)
	n := 0
	for b := make([]byte, 1<<20); ; time.Sleep(50 * time.Millisecond) {
		i, err := io.ReadFull(slow, b)
		if n += i; err != nil {
			break
		}
	}
	if n < len(program) {
		t.Errorf("a slow line gets only %d of %d bytes", n, len(program))
	}
	for what, c := range stuck {
		check(t, c.SetReadDeadline(time.Now().Add(5*time.Second)))
		b, err := io.ReadAll(c)
		reset := binary.BigEndian.AppendUint32([]byte{0, 0, 4, 3, 0}, 1) // RST_STREAM
		gone := !errors.Is(err, os.ErrDeadlineExceeded)
		if what == "HTTP/2 without room" { // only the question ends
			gone = bytes.Contains(b, reset)
		}
		if len(b) >= len(program) || !gone {
			t.Errorf("%s: whoever takes nothing stays: %d bytes, %v", what, len(b), err)
		}
	}
}

// Without a permit for its domain the server makes installers and lines all the same, with nothing but its local addresses. With one they carry both.
func TestInstallersWithLocalAddresses(t *testing.T) {
	m, at, _ := inTheLocalNetwork(t)
	boss := m.boss()
	m.gives("0.9.3", map[string][]byte{"windows-amd64-setup": []byte("the MSI"), "unix-setup": []byte("the script")})
	ask := m.panel(remotehook.Caller{Person: "u9", Username: "petra", Admin: true})
	n := papers.NewInstaller{Group: boss.List.Groups[0].ID, Computers: 3, Days: 7}
	made := func() (i papers.Installer, j papers.Join) {
		t.Helper()
		check(t, ask("POST", "/installers", n, &i))
		check(t, ask("POST", "/joins", nil, &j))
		return i, j
	}
	word := strings.Replace(at, ":", "_", 1)
	i, j := made()
	if f := i.Files; f.LocalOnly || j.LocalOnly || !strings.HasPrefix(f.Name, "ProIdentity-Agent_vpn.example.com_") || !strings.Contains(f.Unix, "https://"+at+" https://vpn.example.com;") || !strings.Contains(j.Line, "https://"+at+" https://vpn.example.com;") || j.Windows == "" {
		t.Errorf("with a permit: %+v %+v", f, j)
	}
	_, code, err := papers.ReadWord(strings.TrimPrefix(i.Files.Arguments, "JOIN="))
	check(t, err)
	if got := papers.Local(code); len(got) != 1 || got[0] != at {
		t.Error("local addresses:", got)
	}
	var st papers.Status
	check(t, boss.Call("GET", "/v1/app/status", nil, &st))
	if len(st.Local) != 1 || st.Local[0] != at || st.State != papers.StateOn {
		t.Errorf("%+v", st)
	}

	m.c.mu.Lock()
	m.c.permit = permit{}
	m.c.mu.Unlock()
	i, j = made()
	if f := i.Files; !f.LocalOnly || !j.LocalOnly || !strings.HasPrefix(f.Name, "ProIdentity-Agent_"+word+"_") || strings.Contains(f.Unix+f.Line+f.Arguments+j.Line, "example.com") || j.Windows != "" {
		t.Errorf("without a permit: %+v %+v", f, j)
	}
	n.Outside = true
	refused(t, papers.CodeNeedsPermit, ask("POST", "/installers", n, nil)) // out there nobody reaches a local address
	n.Outside = false
	m.c.mu.Lock()
	m.c.door = false
	m.c.mu.Unlock()
	refused(t, papers.CodeNeedsPermit, ask("POST", "/installers", n, nil)) // nobody would answer
	refused(t, papers.CodeNeedsPermit, ask("POST", "/joins", nil, nil))
}

// Whoever is connected asks over his link, a computer as an app, and gets the same answers as on 443.
func TestAsksOverTheLink(t *testing.T) {
	m, _, _ := inTheLocalNetwork(t)
	boss := m.boss()
	m.gives("0.9.3", map[string][]byte{"linux-amd64": []byte("the program")})
	d, err := client.NewDevice(m.line(), "PC-1", client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask"))
	check(t, err)
	_, err = d.Join()
	check(t, err)
	check(t, boss.Add(t.Context(), d.Code(), "PC-1", boss.List.Groups[0].ID))
	x := m.c.device(func(x *device) bool { return x.Name == "PC-1" })
	d.Ask = func(q text.Signed) (a text.Signed, err error) {
		b, err := json.Marshal(q)
		check(t, err)
		w := httptest.NewRecorder()
		m.c.calls(link.Identity{Role: link.Agent, ID: x.ID}).ServeHTTP(w, httptest.NewRequest("POST", "/v1/agent/ask", strings.NewReader(string(b))))
		return a, json.NewDecoder(w.Body).Decode(&a)
	}
	if said, err := d.Status(); err != nil || said != accepted {
		t.Error(said, err)
	}
	if w, err := d.Way(); err != nil || len(w.Addresses) == 0 {
		t.Error("no certificates over the link:", err)
	}
	other, err := client.NewDevice(m.line(), "PC-2", d.Ask)
	check(t, err)
	if said, err := other.Join(); err == nil || m.c.device(func(x *device) bool { return x.Computer == "PC-2" }) != nil {
		t.Error("somebody else asks over this link:", said)
	}
	w := httptest.NewRecorder()
	m.c.calls(link.Identity{Role: link.Agent, ID: x.ID}).ServeHTTP(w, httptest.NewRequest("GET", "/v1/agent/program?system=linux-amd64", nil))
	if w.Body.String() != "the program" {
		t.Errorf("%d %.100s", w.Code, w.Body)
	}
	if w := m.says(&device{ID: papers.NewID()}, "GET", "/v1/agent/program?system=linux-amd64", nil); w != http.StatusForbidden {
		t.Error("somebody who wasn't let in:", w)
	}
	var r papers.Released
	check(t, boss.Call("GET", "/v1/app/release", nil, &r))
	if len(r.Release) == 0 {
		t.Error("no release")
	}
	before := len(m.c.setup.Apps)
	again, err := client.NewApp(t.Context(), m.c.keys.server, "u0", "iu0", boss.Way().Key, func(q text.Signed) (a text.Signed, err error) {
		return a, boss.Call("POST", "/v1/app/certificate", q, &a)
	})
	check(t, err)
	again.Close()
	if len(m.c.setup.Apps) != before {
		t.Error("the app is another one now")
	}
}

// The scanner on this machine goes to an address of this machine, says itself what is wrong, and one that has never asked is brought once more.
func TestScannerHereIsLocal(t *testing.T) {
	m, at, _ := inTheLocalNetwork(t)
	m.gives("0.9.3", map[string][]byte{"unix-setup": []byte("the script")})
	needs, setup, folder, state, late := scannerNeeds, runSetup, scannerFolder, scannerState, askTime
	t.Cleanup(func() {
		scannerNeeds, runSetup, scannerFolder, scannerState, askTime = needs, setup, folder, state, late
	})
	scannerNeeds, scannerFolder, scannerState, askTime = 0, t.TempDir(), t.TempDir(), 100*time.Millisecond
	type call struct{ address, code string }
	calls := make(chan call, 9)
	runSetup = func(_, _, address, code string) (string, error) { calls <- call{address, code}; return "", nil }
	ask := m.panel(remotehook.Caller{Person: "u9", Username: "petra", Admin: true})
	m.c.mu.Lock()
	m.c.permit = permit{} // it needs none, whatever the address of the panel is
	m.c.mu.Unlock()
	check(t, ask("POST", "/scanner", nil, nil))
	if c := <-calls; c.address != "https://"+at || len(papers.Local(c.code)) != 1 {
		t.Errorf("%+v", c)
	}
	why := func(what, want string) {
		t.Helper()
		var x papers.ScannerHere
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if check(t, ask("GET", "/scanner", nil, &x)); x.State == papers.ScannerFailed && strings.Contains(x.Why, want) {
				return
			}
		}
		t.Errorf("%s: %+v", what, x)
	}
	says := func(b string) { check(t, os.WriteFile(filepath.Join(scannerState, "status.json"), []byte(b), 0o600)) }
	why("nothing to read", "systemctl status proidentity-scanner")
	says(`{"state":"not connected","detail":"for a domain the server needs a free permit"}`)
	why("the one of 0.8.0", "the new version needs none")
	says(`{"state":"not connected","detail":"dial tcp 192.168.50.2:7443: connect: connection refused"}`)
	why("nobody answers", "it doesn't reach this server")
	says(`{"state":"not connected","detail":"something\u001b[2J new"}`)
	why("anything else", "it says: something [2J new")
	secret := filepath.Join(t.TempDir(), "secret")
	check(t, os.WriteFile(secret, []byte(`{"state":"not connected","detail":"root's secret"}`), 0o600))
	check(t, os.Remove(filepath.Join(scannerState, "status.json")))
	check(t, os.Symlink(secret, filepath.Join(scannerState, "status.json")))
	why("a link to somebody else's file", "systemctl status")

	// The next version of the server: the scanner is installed, and nobody does anything.
	m.c.scannerAgain()
	if len(calls) != 0 {
		t.Error("nothing is installed here")
	}
	check(t, os.Mkdir(filepath.Join(scannerFolder, "bin"), 0o755))
	check(t, os.WriteFile(filepath.Join(scannerFolder, "bin", "agent"), nil, 0o755))
	m.c.scannerAgain()
	c := <-calls
	m.until("it is over", func() bool { return !m.c.installing.runs })
	m.c.scannerAgain()
	if len(calls) != 0 {
		t.Error("it is brought again and again")
	}
	s, err := papers.JoinSettings(c.address, c.code, m.c.keys.server)
	check(t, err)
	d, err := client.NewDevice(s, "server", client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask"))
	check(t, err)
	d.Scanner = true
	_, err = d.Join()
	check(t, err)
	m.c.mu.Lock()
	m.c.installing.next = time.Time{}
	m.c.mu.Unlock()
	m.c.scannerAgain()
	if len(calls) != 0 {
		t.Error("one that has asked is brought once more")
	}
}

// With Docker the container beside gets another line in the same way, with the address at which Docker has opened the private port, and never one in the VPN,
// which is only in the container of the server.
func TestScannerBesideAgain(t *testing.T) {
	m, at, _ := inTheLocalNetwork(t)
	m.gives("0.9.3", map[string][]byte{"unix-setup": []byte("the script")})
	folder, late := besideFolder, askTime
	t.Cleanup(func() { besideFolder, askTime = folder, late })
	besideFolder, askTime = t.TempDir(), 100*time.Millisecond
	m.c.mu.Lock()
	m.c.host.Containers, m.c.wall.heard, m.c.wall.at = true, time.Now(), netip.MustParseAddrPort(at)
	m.c.scanners.Here = scannerIs{Join: papers.NewID()} // the line of 0.8.0, with which it has never come
	m.c.mu.Unlock()
	line := func() string {
		b, _ := os.ReadFile(filepath.Join(besideFolder, "new"))
		return string(b)
	}
	m.c.scannerAgain()
	m.until("there is a new line", func() bool { return line() != "" && !m.c.installing.runs })
	if l := line(); !strings.HasPrefix(l, "https://"+at+" ") || len(papers.Local(strings.Fields(l)[1])) != 1 {
		t.Error(l)
	}
	check(t, os.WriteFile(filepath.Join(besideFolder, "status"), []byte(`{"state":"not connected","detail":"for a domain the server needs a free permit"}`), 0o600))
	if x := m.c.scannerHere(); x.State != papers.ScannerFailed || !strings.Contains(x.Why, "the new version needs none") {
		t.Errorf("%+v", x)
	}
	check(t, os.Remove(filepath.Join(besideFolder, "new")))
	m.c.scannerAgain()
	if line() != "" {
		t.Error("again at once")
	}
}
