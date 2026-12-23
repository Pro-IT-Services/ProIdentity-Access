// Package localnet holds "Disable VPN on local network": per VPN server, how
// the apps tell that a person is already on that server's own network, so the
// VPN isn't needed there and tiles that need it open directly.
//
// Every check an admin sets must pass. The public-IP check is decided here,
// from the address the request comes from; the subnet and probe checks can
// only be made on the device, so the apps get them to check themselves.
package localnet

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/jmoiron/sqlx"
)

const maxEntries = 32

// Config is one VPN server's setting.
type Config struct {
	Enabled   bool     `json:"enabled"`
	PublicIPs []string `json:"public_ips"`
	Subnets   []string `json:"subnets"`
	Probe     string   `json:"probe"`
}

// Validate normalises a config an admin sends.
func (c *Config) Validate() error {
	var err error
	if c.PublicIPs, err = prefixes("public address", c.PublicIPs); err != nil {
		return err
	}
	if c.Subnets, err = prefixes("subnet", c.Subnets); err != nil {
		return err
	}
	c.Probe = strings.TrimSpace(c.Probe)
	if c.Probe != "" {
		if c.Probe, err = normalizeProbe(c.Probe); err != nil {
			return err
		}
	}
	if c.Enabled && len(c.PublicIPs) == 0 && len(c.Subnets) == 0 && c.Probe == "" {
		return errors.New("set at least one check: public addresses, subnets or an address to reach")
	}
	return nil
}

// prefixes accepts IPs and CIDRs, one per entry, and returns them as CIDRs.
func prefixes(what string, in []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var p netip.Prefix
		if strings.Contains(s, "/") {
			pp, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("%q isn't a valid %s; use an address like 203.0.113.10 or a range like 192.168.100.0/24", s, what)
			}
			p = pp.Masked()
		} else {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("%q isn't a valid %s; use an address like 203.0.113.10 or a range like 192.168.100.0/24", s, what)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%s %s would match every address", what, p)
		}
		if !seen[p.String()] {
			seen[p.String()] = true
			out = append(out, p.String())
		}
	}
	if len(out) > maxEntries {
		return nil, fmt.Errorf("at most %d entries per list", maxEntries)
	}
	return out, nil
}

// normalizeProbe accepts an IP ("ping") or IP:port / [IPv6]:port ("TCP"), never
// a host name: the apps must not look names up for this.
func normalizeProbe(s string) (string, error) {
	bad := fmt.Errorf("%q isn't valid; enter an address like 192.168.100.1 (ping) or 192.168.100.1:443 (TCP port)", s)
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" || a.IsUnspecified() {
			return "", bad
		}
		return a.Unmap().String(), nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" || ap.Addr().IsUnspecified() {
		return "", bad
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String(), nil
}

type row struct {
	ServerID  string         `db:"server_id"`
	Enabled   bool           `db:"enabled"`
	PublicIPs sql.NullString `db:"public_ips"`
	Subnets   sql.NullString `db:"subnets"`
	Probe     string         `db:"probe"`
}

func (r row) config() Config {
	c := Config{Enabled: r.Enabled, PublicIPs: []string{}, Subnets: []string{}, Probe: r.Probe}
	if r.PublicIPs.Valid {
		_ = json.Unmarshal([]byte(r.PublicIPs.String), &c.PublicIPs)
	}
	if r.Subnets.Valid {
		_ = json.Unmarshal([]byte(r.Subnets.String), &c.Subnets)
	}
	return c
}

const columns = "server_id, enabled, public_ips, subnets, probe"

// Get returns a server's setting; a server without one has it off.
func Get(db *sqlx.DB, serverID string) (Config, error) {
	var r row
	err := db.Get(&r, "SELECT "+columns+" FROM server_local_network WHERE server_id=?", serverID)
	if errors.Is(err, sql.ErrNoRows) {
		return Config{PublicIPs: []string{}, Subnets: []string{}}, nil
	}
	if err != nil {
		return Config{}, err
	}
	return r.config(), nil
}

// Save stores a validated config.
func Save(db *sqlx.DB, serverID string, c Config) error {
	pub, _ := json.Marshal(c.PublicIPs)
	sub, _ := json.Marshal(c.Subnets)
	_, err := db.Exec(`INSERT INTO server_local_network (server_id, enabled, public_ips, subnets, probe)
		VALUES (?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE enabled=VALUES(enabled), public_ips=VALUES(public_ips), subnets=VALUES(subnets), probe=VALUES(probe)`,
		serverID, c.Enabled, string(pub), string(sub), c.Probe)
	return err
}

// Check is what an app gets for one server: the public-IP result (null when
// the server has no public addresses set) and the checks to make itself.
type Check struct {
	ServerID string   `json:"server_id"`
	PublicIP *bool    `json:"public_ip"`
	Subnets  []string `json:"subnets"`
	Probe    string   `json:"probe,omitempty"`
}

// ForServers returns the checks of the given servers that have it on, with
// the public-IP check decided for clientIP.
func ForServers(db *sqlx.DB, serverIDs []string, clientIP string) ([]Check, error) {
	out := []Check{}
	if len(serverIDs) == 0 {
		return out, nil
	}
	q, args, err := sqlx.In("SELECT "+columns+" FROM server_local_network WHERE enabled=1 AND server_id IN (?)", serverIDs)
	if err != nil {
		return nil, err
	}
	var rows []row
	if err := db.Select(&rows, db.Rebind(q), args...); err != nil {
		return nil, err
	}
	ip, ipErr := netip.ParseAddr(clientIP)
	ip = ip.Unmap()
	for _, r := range rows {
		c := r.config()
		chk := Check{ServerID: r.ServerID, Subnets: c.Subnets, Probe: c.Probe}
		if len(c.PublicIPs) > 0 {
			match := ipErr == nil && matchAny(c.PublicIPs, ip)
			chk.PublicIP = &match
		}
		if chk.PublicIP == nil && len(chk.Subnets) == 0 && chk.Probe == "" {
			continue // nothing to check: never counts as local
		}
		out = append(out, chk)
	}
	return out, nil
}

func matchAny(list []string, ip netip.Addr) bool {
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}
