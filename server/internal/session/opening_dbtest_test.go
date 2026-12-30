//go:build dbtest

package session

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"proidentity/internal/firewall"
	"proidentity/internal/remotehook"
)

// noRemote is a firewall that can't set one kind of rule.
type noRemote struct{ *fakeRules }

func (f noRemote) SyncClientRules(iface, ip string, rules []firewall.Rule) error {
	if slices.ContainsFunc(rules, func(r firewall.Rule) bool { return r.Proto != "" }) {
		return errors.New("not this one")
	}
	return f.fakeRules.SyncClientRules(iface, ip, rules)
}

// Remote management opens its port for people and sessions, and what resources give stays as it is.
func TestOpening(t *testing.T) {
	v := newVPN(t)
	page := func(n string) firewall.Rule { return firewall.Rule{CIDR: "10.20.0." + n + "/32"} }
	remote := []firewall.Rule{{CIDR: "10.77.0.1/32", Ports: "7443", Proto: "tcp"}, {CIDR: "192.168.1.2/32", Ports: "7443", Proto: "tcp"}}
	at := []netip.AddrPort{netip.MustParseAddrPort("10.77.0.1:7443"), netip.MustParseAddrPort("192.168.1.2:7443")}
	admin, anna, bernd := v.user("admin", "10.20.0.1"), v.user("anna", "10.20.0.2"), v.user("bernd", "10.20.0.3")
	v.db.MustExec("UPDATE users SET is_admin=1 WHERE id=?", admin)
	s := map[string]string{"1": v.connect(admin, "k1", "").AssignedIP, "2": v.connect(anna, "k2", "").AssignedIP}
	third := v.connect(bernd, "k3", "")
	s["3"] = third.AssignedIP
	check := func(what string, open string) {
		t.Helper()
		for n, ip := range s {
			want := []firewall.Rule{page(n)}
			if strings.Contains(open, n) {
				want = append(want, remote...)
			}
			if got := v.rules.rules[ip]; !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %s has %v, want %v", what, n, got, want)
			}
		}
	}
	check("never on", "")
	v.Open(remotehook.Opening{At: at})
	check("only the full admin", "1")
	v.Open(remotehook.Opening{At: at, People: []string{anna}})
	check("and somebody with rights", "12")
	v.Open(remotehook.Opening{At: at, Sessions: []string{third.ID}})
	check("a computer, whoever works there", "13")
	v.db.MustExec("UPDATE users SET is_admin=0 WHERE id=?", admin)
	v.ResyncAll()
	check("no admin any more", "3")

	// Connected anew, the computer has another session.
	if err := v.Terminate(third.ID); err != nil {
		t.Fatal(err)
	}
	again, config, _, err := v.CreateSession(bernd, v.server, "k3", SessionMetadata{})
	if err != nil {
		t.Fatal(err)
	}
	s["3"] = again.AssignedIP
	check("nobody", "")
	v.Open(remotehook.Opening{At: at, People: []string{bernd}})
	check("his rights", "3")
	if again, now, _, err := v.CreateSession(bernd, v.server, "k4", SessionMetadata{}); err != nil || !reflect.DeepEqual(v.rules.rules[again.AssignedIP], append([]firewall.Rule{page("3")}, remote...)) {
		t.Error("a session that begins now:", v.rules.rules[again.AssignedIP], err)
	} else if routes := func(c string) string { return c[strings.Index(c, "AllowedIPs"):] }; routes(now) != routes(config) {
		t.Error("its app sends more through the VPN than the resources need:", now)
	}
	check("his rights, before the database starts anew", "3")
	for _, table := range []string{"sessions", "user_server_access", "user_bundle_access"} { // that can't be read just now
		v.db.MustExec("RENAME TABLE " + table + " TO gone")
		err := v.Open(remotehook.Opening{People: []string{bernd}})
		v.db.MustExec("RENAME TABLE gone TO " + table)
		if err == nil {
			t.Errorf("without %s nobody hears that a rule may have stayed", table)
		}
		if err := v.Open(remotehook.Opening{At: at, People: []string{bernd}}); err != nil {
			t.Error(err)
		}
	}
	if err := v.Open(remotehook.Opening{People: []string{bernd}}); err != nil {
		t.Error(err)
	}
	check("switched off", "")

	v.fw = noRemote{v.rules}
	v.Open(remotehook.Opening{At: at, People: []string{bernd}})
	check("the rules can't be set: the VPN goes on", "")
	if _, _, _, err := v.CreateSession(anna, v.server, "k5", SessionMetadata{}); err != nil {
		t.Error(err)
	}
}
