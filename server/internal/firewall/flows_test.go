package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"github.com/ti-mo/conntrack"
)

// fakeFlows is a table of open connections by name.
type fakeFlows struct {
	open    map[string]conntrack.Flow
	dumpErr error
	closed  int
}

func (f *fakeFlows) Dump(*conntrack.DumpOptions) ([]conntrack.Flow, error) {
	var out []conntrack.Flow
	for _, flow := range f.open {
		out = append(out, flow)
	}
	return out, f.dumpErr
}

func (f *fakeFlows) Delete(d conntrack.Flow) error {
	for name, flow := range f.open {
		if flow.TupleOrig == d.TupleOrig {
			delete(f.open, name)
			return nil
		}
	}
	return fmt.Errorf("netlink receive: %w", syscall.ENOENT)
}

func (f *fakeFlows) Close() error { f.closed++; return nil }

func (f *fakeFlows) names() []string {
	var out []string
	for name := range f.open {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func connection(proto uint8, src string, dst string, port uint16) conntrack.Flow {
	return conntrack.NewFlow(proto, 0, netip.MustParseAddr(src), netip.MustParseAddr(dst), 50000, port, 60, 0)
}

func openConnections() *fakeFlows {
	// To a port of the gateway that is forwarded to 10.1.0.5:3389.
	forwarded := connection(6, "10.8.1.2", "10.8.1.1", 9000)
	forwarded.TupleReply.IP.SourceAddress = netip.MustParseAddr("10.1.0.5")
	forwarded.TupleReply.Proto.SourcePort = 3389
	return &fakeFlows{open: map[string]conntrack.Flow{
		"rdp":           connection(6, "10.8.1.2", "10.1.0.5", 3389),
		"rdp udp":       connection(17, "10.8.1.2", "10.1.0.5", 3389),
		"rdp forwarded": forwarded,
		"web":           connection(6, "10.8.1.2", "10.1.0.5", 443),
		"ping":          connection(1, "10.8.1.2", "10.1.0.5", 0),
		"files":         connection(6, "10.8.1.2", "10.2.0.9", 445),
		"from office":   connection(6, "10.1.0.5", "10.8.1.2", 5900),
		"other client":  connection(6, "10.8.1.3", "10.1.0.5", 3389),
		"host":          connection(6, "192.0.2.10", "192.0.2.20", 3389),
	}}
}

// A9: taking a right away ends the connections it allowed, and only those.
func TestRemovedRulesEndTheirOpenConnections(t *testing.T) {
	flows := openConnections()
	m := &Manager{ipt: &fakeIPT{}, openFlows: func() (flowTable, error) { return flows, nil }}
	all := []Rule{{CIDR: "10.1.0.5/32", Ports: "443,3000-4000"}, {CIDR: "10.2.0.0/24"}}
	if err := m.SyncClientRules("wg0", "10.8.1.2", all); err != nil {
		t.Fatal(err)
	}
	if len(flows.open) != 9 {
		t.Fatalf("giving rights ended connections: %v left", flows.names())
	}
	if err := m.SyncClientRules("wg0", "10.8.1.2", []Rule{{CIDR: "10.1.0.5/32", Ports: "443"}, {CIDR: "10.2.0.0/24"}}); err != nil {
		t.Fatal(err)
	}
	want := []string{"files", "from office", "host", "other client", "ping", "web"}
	if got := flows.names(); !slices.Equal(got, want) {
		t.Fatalf("open: %v, want %v", got, want)
	}
	// Replaced by a narrower rule that still covers the connection.
	if err := m.SyncClientRules("wg0", "10.8.1.2", []Rule{{CIDR: "10.1.0.5/32", Ports: "443"}, {CIDR: "10.2.0.9/32", Ports: "445"}}); err != nil {
		t.Fatal(err)
	}
	if got := flows.names(); !slices.Equal(got, want) {
		t.Fatalf("open: %v, want %v", got, want)
	}
	if flows.closed != 2 {
		t.Fatalf("table closed %d times, want 2", flows.closed)
	}
}

func TestEndOfASessionEndsAllItsConnections(t *testing.T) {
	flows := openConnections()
	m := &Manager{ipt: &fakeIPT{}, openFlows: func() (flowTable, error) { return flows, nil }}
	if err := m.RemoveClient("wg0", "10.8.1.2"); err != nil {
		t.Fatal(err)
	}
	if got, want := flows.names(), []string{"host", "other client"}; !slices.Equal(got, want) {
		t.Fatalf("open: %v, want %v", got, want)
	}
}

func TestUnreadableConnectionsAreOnlyLogged(t *testing.T) {
	for name, open := range map[string]func() (flowTable, error){
		"no access": func() (flowTable, error) { return nil, errors.New("operation not permitted") },
		"no list":   func() (flowTable, error) { return &fakeFlows{dumpErr: errors.New("no buffer space")}, nil },
	} {
		f := &fakeIPT{}
		m := &Manager{ipt: f, openFlows: open}
		_ = m.SyncClientRules("wg0", "10.8.1.2", []Rule{{CIDR: "10.1.0.0/24"}})
		if err := m.SyncClientRules("wg0", "10.8.1.2", nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := m.RemoveClient("wg0", "10.8.1.2"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if len(f.rules) != 0 {
			t.Errorf("%s: rules left: %v", name, f.rules)
		}
	}
}
