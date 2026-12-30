//go:build linux

package remote

import (
	"database/sql"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jmoiron/sqlx"

	"proidentity/internal/pushauth"
	"proidentity/internal/remote/store"
	"proidentity/internal/storagekey"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// app is an installation of the Access app that somebody has signed in on. Each one has at
// most one, with the keys that it named last.
type app struct {
	ID text.ID `json:"id"`
	signIn
	Keys  text.Pair `json:"keys"`
	Since int64     `json:"since"` // its newest certificates
	// Address is where it asked for them from, for a further computer of the same person.
	Address string `json:"address,omitempty"`
}

// signIn is what the rights of an app hang on. All of it stands in today's tables of the VPN
// server, and it is looked up at every call.
type signIn struct {
	Person       string `json:"person"`
	Installation string `json:"installation"`
	TokenVersion int    `json:"token_version"` // another password or "sign out everywhere" ends it
	Session      string `json:"session"`       // as in revoked_tokens: signing out ends it
	Until        int64  `json:"until"`         // then it runs out. The app gets a longer one now and then (webStatus)
}

// person is who an app belongs to, as the tables say it now.
type person struct {
	Username, Name string // Name can be empty
	Email          string // for the first phone only
	Computer       string
	Admin          bool     // a full admin
	Roles          []string // IDs
}

var errNotAllowed = errors.New("this sign-in or this computer doesn't count any more, or this person was blocked")

// tables asks the database of the VPN server. key opens the one secret in it that this part needs (proIdentity).
type tables struct {
	db  *sqlx.DB
	key *storagekey.Key
}

type accountRow struct {
	ID           string `db:"id"`
	Username     string `db:"username"`
	First        string `db:"first_name"`
	Last         string `db:"last_name"`
	Email        string `db:"email"`
	Admin        bool   `db:"is_admin"`
	TokenVersion int    `db:"token_version"`
}

const activeAccounts = "SELECT id, username, first_name, last_name, email, is_admin, token_version FROM users WHERE is_active=1"

// name is what a colleague reads beside the username. One that could mislead is left out.
func (a accountRow) name() string {
	if n := strings.TrimSpace(a.First + " " + a.Last); text.CheckName(n) == nil {
		return n
	}
	return ""
}

func (t tables) read(id string) (a accountRow, p person, err error) {
	err = t.db.Get(&a, activeAccounts+" AND id=?", id)
	if errors.Is(err, sql.ErrNoRows) {
		return a, p, errNotAllowed
	}
	if err == nil {
		err = t.db.Select(&p.Roles, "SELECT group_id FROM user_groups WHERE user_id=?", id)
	}
	p.Username, p.Name, p.Email, p.Admin = a.Username, a.name(), a.Email, a.Admin
	return a, p, err
}

// account is somebody who isn't blocked, whether signed in or not.
func (t tables) account(id string) (person, error) {
	_, p, err := t.read(id)
	return p, err
}

// person says who it is, if this sign-in still counts: somebody who isn't blocked, on an own
// computer that wasn't revoked. What this person may do says the signed list. Any other error
// means that nobody knows.
func (t tables) person(s signIn) (p person, err error) {
	if time.Now().Unix() >= s.Until {
		return p, errNotAllowed
	}
	a, p, err := t.read(s.Person)
	if err == nil && a.TokenVersion != s.TokenVersion {
		return p, errNotAllowed
	}
	if err == nil {
		err = t.db.Get(&p.Computer, "SELECT device_name FROM installations WHERE id=? AND user_id=? AND is_active=1", s.Installation, s.Person)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return p, errNotAllowed
	}
	if err != nil {
		return p, err
	}
	ended := 0
	if err := t.db.Get(&ended, "SELECT COUNT(*) FROM revoked_tokens WHERE token_hash=?", s.Session); err != nil {
		return p, err
	}
	if ended > 0 {
		return p, errNotAllowed
	}
	if text.CheckName(p.Computer) != nil { // the certificate must show exactly one name
		p.Computer = "Computer " + s.Installation[:min(8, len(s.Installation))]
	}
	return p, nil
}

// everybody is who could get rights, and today's roles.
func (t tables) everybody() (out papers.People, err error) {
	var accounts []accountRow
	var roles []struct{ ID, Name string }
	var in []struct {
		User  string `db:"user_id"`
		Group string `db:"group_id"`
	}
	if err := errors.Join(t.db.Select(&accounts, activeAccounts+" ORDER BY username"), t.db.Select(&roles, "SELECT id, name FROM `groups` ORDER BY name"),
		t.db.Select(&in, "SELECT user_id, group_id FROM user_groups")); err != nil {
		return out, err
	}
	for _, a := range accounts {
		out.People = append(out.People, papers.Account{ID: a.ID, Username: a.Username, Name: a.name()})
	}
	for _, r := range roles {
		x := papers.Role{ID: r.ID, Name: r.Name, People: []string{}}
		for _, m := range in {
			if m.Group == r.ID && slices.ContainsFunc(accounts, func(a accountRow) bool { return a.ID == m.User }) {
				x.People = append(x.People, m.User)
			}
		}
		out.Roles = append(out.Roles, x)
	}
	return out, nil
}

// vpnSession is a connection with one of our VPN servers.
type vpnSession struct {
	ID     string `db:"id"`
	Source string `db:"source"` // where the app has asked for it from, on 443
}

func (t tables) sessionsAt(address netip.Addr) (list []vpnSession, err error) {
	err = t.db.Select(&list, "SELECT id, COALESCE(source_ip, '') AS source FROM sessions WHERE assigned_ip=?", address.String())
	return list, err
}

func (t tables) add(e store.Event) error { return store.Add(t.db, e) }

func (t tables) events(before int64, n int) ([]papers.LogEntry, error) {
	return store.Events(t.db, before, n)
}

func (t tables) alerts(after int64) ([]papers.Alert, error) {
	return store.Alerts(t.db, alertKinds, after, time.Now().Add(-keepAlerts).Unix(), mostAlerts)
}

func (t tables) seen(person string) (int64, error)   { return store.Seen(t.db, person) }
func (t tables) see(person string, line int64) error { return store.See(t.db, person, line) }

// proIdentity is the key for ProIdentity that the panel has and how it is used, the same as for signing in. Without a key it is empty.
func (t tables) proIdentity() (pushauth.Account, error) { return pushauth.Read(t.db, t.key) }

// secondFactor says whether somebody signs in with a second one, a code or the phone.
func (t tables) secondFactor(id string) (has bool, err error) {
	err = t.db.Get(&has, "SELECT totp_enabled FROM users WHERE is_active=1 AND id=?", id)
	return has, err
}

func (t tables) serverName() (name string) {
	_ = t.db.Get(&name, "SELECT `value` FROM settings WHERE `key`='vpn_name'")
	if name == "" {
		name = "Managed VPN" // as /info says it
	}
	return name
}

// limits counts how often somebody has done something. Strangers can have many addresses, so
// they are counted apart and can't take the place of people, apps and devices. If there are too
// many, the oldest one is forgotten: a full table never keeps out a new device.
type limits struct {
	mu            sync.Mutex
	known, others map[string]*times
}

type times struct {
	in  time.Duration
	all []time.Time
}

const maxCounted = 10000

func (l *limits) ok(what string, most int, in time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return count(&l.known, what, most, in)
}

func (l *limits) stranger(what, address string, most int, in time.Duration) bool {
	if a, err := netip.ParseAddr(address); err == nil && a.Is6() && !a.Is4In6() { // everybody has as many of these as he likes
		p, _ := a.Prefix(64)
		address = p.String()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return count(&l.others, what+" "+address, most, in)
}

func count(m *map[string]*times, what string, most int, in time.Duration) bool {
	now := time.Now()
	t := (*m)[what]
	if t == nil {
		if len(*m) >= maxCounted {
			oldest, since := "", now
			for name, o := range *m {
				if n := len(o.all); n == 0 || now.Sub(o.all[n-1]) > o.in {
					delete(*m, name)
				} else if oldest == "" || o.all[n-1].Before(since) {
					oldest, since = name, o.all[n-1]
				}
			}
			if len(*m) >= maxCounted {
				delete(*m, oldest)
			}
		}
		if *m == nil {
			*m = map[string]*times{}
		}
		t = &times{in: in}
		(*m)[what] = t
	}
	for len(t.all) > 0 && now.Sub(t.all[0]) > in {
		t.all = t.all[1:]
	}
	if len(t.all) >= most {
		return false
	}
	t.all = append(t.all, now)
	return true
}
