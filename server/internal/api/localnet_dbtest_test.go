//go:build dbtest

package api

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"
)

type localNetReply struct {
	Servers []struct {
		ServerID string   `json:"server_id"`
		PublicIP *bool    `json:"public_ip"`
		Subnets  []string `json:"subnets"`
		Probe    string   `json:"probe"`
	} `json:"servers"`
}

func TestLocalNetwork(t *testing.T) {
	h := newHarness(t)
	admin := h.user("lnadmin", true, "admin-password")
	alice := h.user("lnalice", false, "pw")
	bob := h.user("lnbob", false, "pw")
	srv := uuid.New().String()
	h.db.MustExec(`INSERT INTO wg_servers (id, name, endpoint, port, interface_name, private_key, public_key, subnet, external, is_active, created_at)
		VALUES (?, 'Office', 'vpn.example.test', 51820, 'wg8', '', 'pub', '10.249.0.0/24', 1, 1, NOW())`, srv)
	h.db.MustExec("INSERT INTO user_server_access (user_id, server_id) VALUES (?, ?)", alice, srv)
	path := "/api/v1/admin/servers/" + srv + "/local-network"

	read := func(user string) localNetReply {
		var v localNetReply
		if err := json.Unmarshal([]byte(h.expect(200, "GET", "/api/v1/local-network", user, nil)), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if got := read(alice); len(got.Servers) != 0 {
		t.Fatalf("off by default, got %+v", got)
	}

	// The admin fills in their own address, as the form offers.
	var cur struct {
		YourIP string `json:"your_ip"`
	}
	if err := json.Unmarshal([]byte(h.expect(200, "GET", path, admin, nil)), &cur); err != nil || cur.YourIP == "" {
		t.Fatalf("no your_ip: %v %+v", err, cur)
	}
	h.expect(400, "PUT", path, admin, map[string]any{"enabled": true})
	h.expect(400, "PUT", path, admin, map[string]any{"enabled": true, "probe": "nas.local"})
	h.expect(200, "PUT", path, admin, map[string]any{
		"enabled": true, "public_ips": []string{cur.YourIP}, "subnets": []string{"192.168.100.0/24"}, "probe": "192.168.100.1:443",
	})

	got := read(alice)
	if len(got.Servers) != 1 || got.Servers[0].ServerID != srv || got.Servers[0].PublicIP == nil || !*got.Servers[0].PublicIP ||
		len(got.Servers[0].Subnets) != 1 || got.Servers[0].Probe != "192.168.100.1:443" {
		t.Fatalf("unexpected reply: %+v", got)
	}
	if len(read(bob).Servers) != 0 {
		t.Fatal("someone without the server sees its setting")
	}

	// From elsewhere: the public address doesn't match.
	h.expect(200, "PUT", path, admin, map[string]any{"enabled": true, "public_ips": []string{"203.0.113.10"}})
	got = read(alice)
	if len(got.Servers) != 1 || got.Servers[0].PublicIP == nil || *got.Servers[0].PublicIP {
		t.Fatalf("public address should not match: %+v", got)
	}

	// Turned off: nothing for the apps.
	h.expect(200, "PUT", path, admin, map[string]any{"enabled": false, "public_ips": []string{"203.0.113.10"}})
	if len(read(alice).Servers) != 0 {
		t.Fatal("still sent when off")
	}
	h.expect(403, "PUT", path, alice, map[string]any{"enabled": false})
}
