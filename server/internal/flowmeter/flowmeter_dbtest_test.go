//go:build linux && dbtest

package flowmeter

import (
	"net/netip"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/ti-mo/conntrack"
	"proidentity/internal/db"
)

// N18: a program that opens many connections to one place adds one row per
// sampling window, with the sum of them, not one per connection.
func TestOneRowPerDestinationAndWindow(t *testing.T) {
	dsn := os.Getenv("PROIDENTITY_TEST_DSN")
	if dsn == "" {
		t.Skip("PROIDENTITY_TEST_DSN not set")
	}
	d, err := db.OpenForMigration(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.MigrateDir(d, os.Getenv("PROIDENTITY_TEST_MIGRATIONS")); err != nil {
		t.Fatal(err)
	}
	d.MustExec("DELETE FROM sessions")
	d.MustExec("DELETE FROM resources")
	d.MustExec("DELETE FROM traffic_flows")
	server, resource := uuid.New().String(), uuid.New().String()
	d.MustExec("INSERT INTO resources (id, name, ip_address, type) VALUES (?, 'web', '10.1.0.5', 'host')", resource)
	users := map[string]string{}
	for name, ip := range map[string]string{"alice": "10.8.1.2", "bob": "10.8.1.3"} {
		id := uuid.New().String()
		users[name] = id
		d.MustExec("INSERT INTO users (id, username, email, password_hash, is_active) VALUES (?, ?, ?, 'x', 1)", id, name+id[:8], id[:8]+"@example.test")
		d.MustExec("INSERT INTO sessions (id, user_id, server_id, client_public_key, assigned_ip) VALUES (?, ?, ?, 'key', ?)", uuid.New().String(), id, server, ip)
	}

	flow := func(src, dst string, proto uint8, sport, dport uint16, sent, received uint64) conntrack.Flow {
		f := conntrack.NewFlow(proto, 0, netip.MustParseAddr(src), netip.MustParseAddr(dst), sport, dport, 60, 0)
		f.CountersOrig = conntrack.Counter{Packets: 1, Bytes: sent}
		f.CountersReply = conntrack.Counter{Packets: 2, Bytes: received}
		return f
	}
	m := New(d, 0)
	many := func(each uint64) []conntrack.Flow {
		flows := []conntrack.Flow{
			flow("10.8.1.2", "10.1.0.5", 6, 40000, 80, 7, 7),     // another port
			flow("10.8.1.2", "10.1.0.5", 17, 40000, 443, 7, 7),   // another protocol
			flow("10.8.1.2", "10.1.0.9", 6, 40000, 443, 7, 7),    // another destination
			flow("10.8.1.3", "10.1.0.5", 6, 40000, 443, 7, 7),    // another person
			flow("192.0.2.9", "10.1.0.5", 6, 40000, 443, 99, 99), // not a VPN client
		}
		for port := uint16(50000); port < 50100; port++ {
			flows = append(flows, flow("10.8.1.2", "10.1.0.5", 6, port, 443, each, 10*each))
		}
		return flows
	}
	m.record(many(100))
	m.record(many(150)) // each has sent 50 more since

	var rows []struct {
		Sent     uint64 `db:"bytes_tx"`
		Received uint64 `db:"bytes_rx"`
		Packets  uint64 `db:"pkts_tx"`
	}
	if err := d.Select(&rows, `SELECT bytes_tx, bytes_rx, pkts_tx FROM traffic_flows
		WHERE user_id=? AND server_id=? AND resource_id=? AND dst_ip='10.1.0.5' AND dst_port=443 AND proto='tcp' ORDER BY id`,
		users["alice"], server, resource); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("%d rows for two windows, want 2", len(rows))
	}
	if rows[0].Sent != 10000 || rows[0].Received != 100000 || rows[0].Packets != 100 || rows[1].Sent != 5000 || rows[1].Received != 50000 {
		t.Errorf("rows = %+v, want 10000/100000 and then 5000/50000 bytes", rows)
	}
	var total int
	if err := d.Get(&total, "SELECT COUNT(*) FROM traffic_flows"); err != nil {
		t.Fatal(err)
	}
	if total != 6 { // the two above and the four other ones, once
		t.Errorf("%d rows in total, want 6", total)
	}
}
