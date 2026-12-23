package daemon

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"wg-client/internal/ipc"
)

// dnsTable stands in for the system's DNS settings: what's in place, by id.
type dnsTable struct{ entries map[string]string }

func (d *dnsTable) set(id string, _ int, c dnsConfig) error {
	d.entries[id] = strings.Join(c.servers, " ") + " | " + strings.Join(c.match, " ") + " | " + strings.Join(c.search, " ")
	return nil
}

func (d *dnsTable) clear(id string) { delete(d.entries, id) }

func newDNSSession(d *dnsTable, id, profile string) *ovpnSession {
	return &ovpnSession{id: id, status: ipc.StatusConnecting, reaped: make(chan struct{}), dns: &sessionDNS{
		id: id, order: nextDNSOrder(), profile: readProfileDNS(profile), set: d.set, clear: d.clear}}
}

const (
	pushLine      = ">LOG:1797983548,,PUSH: Received control message: 'PUSH_REPLY,%s'"
	connectedLine = ">STATE:1797983548,CONNECTED,SUCCESS,10.250.0.10,127.0.0.1,21194,,"
	reconnectLine = ">STATE:1797983554,RECONNECTING,ping-restart,,,,,"
)

func TestDNSOfAnOpenVPNConnection(t *testing.T) {
	for _, c := range []struct{ name, profile, push, want string }{
		{"dhcp-option", "client\n", "route 10.1.0.0 255.255.0.0,dhcp-option DNS 10.0.0.10,dhcp-option DNS 10.0.0.11,dhcp-option DNS6 fd00::1,dhcp-option DOMAIN corp.example,dhcp-option DOMAIN-SEARCH b.example",
			"10.0.0.10 10.0.0.11 fd00::1 |  | corp.example b.example"},
		{"dns server", "client\n", "dns server 1 address 10.0.0.2,dns server 0 address 10.0.0.1 [fd00::1]:53,dns search-domains corp.example,dhcp-option DNS 10.0.0.10",
			"10.0.0.1 fd00::1 |  | corp.example"},
		{"split DNS", "client\n", "dns server 0 address 10.0.0.1:53,dns server 0 resolve-domains a.example b.example", "10.0.0.1 | a.example b.example | "},
		{"unusable servers are skipped", "client\n", "dns server 0 address 10.0.0.1,dns server 0 transport DoT,dns server 1 address 10.0.0.2:5353,dns server 2 address 10.0.0.3,dns server 2 dnssec yes,dns server 3 address 10.0.0.4,dns server 3 transport plain",
			"10.0.0.4 |  | "},
		{"only unusable servers", "client\n", "dns server 0 address 10.0.0.1,dns server 0 transport DoH,dhcp-option DNS 10.0.0.10", ""},
		{"nothing pushed", "client\n", "route 10.1.0.0 255.255.0.0", ""},
		{"a domain alone", "client\n", "dhcp-option DOMAIN corp.example", ""},
		{"from the profile", "client\ndhcp-option DNS 10.0.0.20\nsetenv opt dhcp-option DOMAIN own.example\n", "topology subnet", "10.0.0.20 |  | own.example"},
		{"both", "client\ndhcp-option DNS 10.0.0.20\n", "dhcp-option DNS 10.0.0.10", "10.0.0.20 10.0.0.10 |  | "},
		{"pushed server replaces the profile's", "client\ndns server 0 address 10.0.0.20\ndns server 0 resolve-domains x.example\n", "dns server 0 address 10.0.0.1", "10.0.0.1 |  | "},
		{"the profile's own priority", "client\ndns server -5 address 10.0.0.20\n", "dns server 0 address 10.0.0.1,dns server -9 address 10.0.0.9", "10.0.0.20 |  | "},
		{"route-nopull", "client\nroute-nopull\npull-filter accept dhcp-option\n", "dhcp-option DNS 10.0.0.10", ""},
		{"pull-filter", "client\npull-filter accept \"dhcp-option DNS 10.0.0.1\"\npull-filter ignore \"dhcp-option DNS\"\n", "dhcp-option DNS 9.9.9.9,dhcp-option DNS 10.0.0.10", "10.0.0.10 |  | "},
		{"not an option", "client\n# dhcp-option DNS 1.1.1.1\n<ca>\ndhcp-option DNS 1.1.1.1\n</ca>\n", "topology subnet", ""},
		{"a bad value", "client\n", "dhcp-option DNS dns.corp.example,dhcp-option DNS 10.0.0.300,dhcp-option DOMAIN a;b", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := checkOpenVPNConfig(c.profile); err != nil {
				t.Fatal(err)
			}
			d := &dnsTable{entries: map[string]string{}}
			m := NewOpenVPNManager(nil)
			s := newDNSSession(d, "s", c.profile)
			m.handleMgmtLine(s, nil, fmt.Sprintf(pushLine, c.push))
			if len(d.entries) != 0 {
				t.Fatal("DNS was set before the connection was up")
			}
			m.handleMgmtLine(s, nil, connectedLine)
			if got := d.entries["s"]; got != c.want {
				t.Errorf("got  %q\nwant %q", got, c.want)
			}
		})
	}
}

// openvpn cuts a long list of options into several messages.
func TestPushedDNSInSeveralMessages(t *testing.T) {
	d := &dnsTable{entries: map[string]string{}}
	m := NewOpenVPNManager(nil)
	s := newDNSSession(d, "s", "client\n")
	m.handleMgmtLine(s, nil, fmt.Sprintf(pushLine, "dhcp-option DNS 10.0.0.10,route 10.1.0.0 255.255.0.0,push-continuation 2"))
	m.handleMgmtLine(s, nil, fmt.Sprintf(pushLine, "dhcp-option DOMAIN corp.example,push-continuation 1"))
	m.handleMgmtLine(s, nil, connectedLine)
	if got := d.entries["s"]; got != "10.0.0.10 |  | corp.example" {
		t.Errorf("got %q", got)
	}
}

func TestDNSGoesWithItsConnection(t *testing.T) {
	d := &dnsTable{entries: map[string]string{}}
	m := NewOpenVPNManager(nil)
	a, b := newDNSSession(d, "a", "client\n"), newDNSSession(d, "b", "client\n")
	push := func(s *ovpnSession, server string) {
		m.handleMgmtLine(s, nil, fmt.Sprintf(pushLine, "dhcp-option DNS "+server))
		m.handleMgmtLine(s, nil, connectedLine)
	}
	push(a, "10.0.0.1")
	push(b, "10.0.0.2")

	// While it reconnects, the servers can't be reached. What was pushed before
	// doesn't count any more, and the other connection isn't touched.
	order := a.dns.order
	m.handleMgmtLine(a, nil, reconnectLine)
	if _, left := d.entries["a"]; left || d.entries["b"] == "" {
		t.Fatalf("while reconnecting: %q", d.entries)
	}
	push(a, "10.0.0.3")
	if got := d.entries["a"]; got != "10.0.0.3 |  | " {
		t.Errorf("after reconnecting: %q", got)
	}
	if a.dns.order != order {
		t.Error("reconnecting changed which of the two connections is asked first")
	}

	m.handleMgmtLine(b, nil, ">STATE:1797983563,EXITING,SIGTERM,,,,,")
	if _, left := d.entries["b"]; left || d.entries["a"] == "" {
		t.Fatalf("after one ended: %q", d.entries)
	}

	// The process ended without a word. A message still being handled then mustn't
	// leave its servers behind.
	a.dns.end()
	push(a, "10.0.0.1")
	if len(d.entries) != 0 {
		t.Errorf("left behind: %q", d.entries)
	}
}

func TestDNSIsRemovedWhenOpenVPNDies(t *testing.T) {
	d := &dnsTable{entries: map[string]string{}}
	m := NewOpenVPNManager(nil)
	s := newDNSSession(d, "s", "client\ndhcp-option DNS 10.0.0.1\n")
	s.cmd = exec.Command(os.Args[0], "-test.run=^$")
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	m.handleMgmtLine(s, nil, connectedLine)
	if len(d.entries) != 1 {
		t.Fatal("DNS wasn't set")
	}
	m.reap(s)
	if len(d.entries) != 0 {
		t.Errorf("left behind: %q", d.entries)
	}
}

// Names in a certificate, or anything else that's repeated in the log before the
// server is known to be the right one, can't pass for its options.
func TestOnlyOpenVPNsOwnPushMessageCounts(t *testing.T) {
	for _, line := range []string{
		">LOG:1,,VERIFY ERROR: depth=0, error=self signed: CN=PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 6.6.6.6'",
		">LOG:1,W,WARNING: PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 6.6.6.6'",
		">LOG:1,,PUSH: Received control message: 'PUSH_REQUEST'",
		">LOG:PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 6.6.6.6'",
		"",
	} {
		if got := pushedOptions(line); got != nil {
			t.Errorf("%q gave %q", line, got)
		}
	}
	if got := pushedOptions(fmt.Sprintf(pushLine, "a 1,b 2")); !slices.Equal(got, []string{"a 1", "b 2"}) {
		t.Errorf("a real one gave %q", got)
	}
}
