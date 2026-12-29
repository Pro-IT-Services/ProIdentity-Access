//go:build linux

package remote

import (
	"errors"
	"time"

	"proidentity/remote/link"
	"proidentity/remote/local"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// serverKeys are the server's own keys. The main key isn't among them: it was made in the first
// admin's app and lies there. It has signed the paper that names the public halves.
type serverKeys struct {
	Private papers.Private `json:"private"`
	Server  papers.Server  `json:"server"`
}

// keys are the working keys, ready for use.
type keys struct {
	papers.Working
	private   papers.Private
	server    papers.Server
	settings  sign.Key
	tickets   sign.Key
	authority link.Authority

	control link.Config    // for the links that end here
	relay   local.RelayKey // what the relay gets
	issued  time.Time      // the certificates of both
}

// renewAfter is half of the 30 days that the certificates of relay and Control last.
const renewAfter = 15 * 24 * time.Hour

func (l *serverKeys) open() (*keys, error) {
	k := &keys{private: l.Private, server: l.Server}
	var err, e1, e2, e3 error
	if k.Working, err = l.Server.Working(); err != nil {
		return nil, err
	}
	k.settings, e1 = l.Private.Settings.Key()
	k.tickets, e2 = l.Private.Tickets.Key()
	k.authority, e3 = l.Private.AuthorityOf(k.Working)
	if err := errors.Join(e1, e2, e3); err != nil {
		return nil, err
	}
	return k.renewed()
}

// renewed has new certificates for relay and Control. k itself may be in use, so it stays.
func (k keys) renewed() (*keys, error) {
	now := time.Now()
	side := func(role link.Role, id text.ID, seeds sign.Seeds) (c link.Config, err error) {
		c = link.Config{Self: link.Identity{Role: role, ID: id}, Trust: k.Trust}
		if c.Key, err = seeds.Key(); err != nil {
			return c, err
		}
		public, err := c.Key.Public()
		if err != nil {
			return c, err
		}
		c.PQ, c.Classic, err = k.authority.Issue(c.Self, "", public, now)
		return c, err
	}
	control, e1 := side(link.Control, k.List.Control, k.private.Control)
	relay, e2 := side(link.Relay, k.List.Relay, k.private.Relay)
	if err := errors.Join(e1, e2); err != nil {
		return nil, err
	}
	k.control, k.issued = control, now
	k.relay = local.RelayKey{Server: k.server, Private: k.private.Relay, PQ: relay.PQ, Classic: relay.Classic}
	return &k, nil
}

// certificates are what an app or a device gets to connect with.
func (k *keys) certificates(who link.Identity, computer string, public text.Pair, addresses []string) (*text.Certificates, error) {
	pq, classic, err := k.authority.Issue(who, computer, public, time.Now())
	return &text.Certificates{PQ: pq, Classic: classic, Relay: k.List.Relay, Control: k.List.Control, Addresses: addresses}, err
}

// code is what people compare: "remote status" shows it, and the app.
func (k *keys) code() string {
	sum, err := text.Sum(text.KeyMain{Keys: k.server.MainKey})
	if err != nil {
		return err.Error()
	}
	return text.ShortCode(sum)
}
