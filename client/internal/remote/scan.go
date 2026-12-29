package remote

import (
	"context"
	"errors"
	"slices"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/files"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/scan"
	"proidentity/remote/text"
)

// Files are checked by a scanner before they count as arrived (package scan). This app brings them there, beside the copying, and asks the person for a
// password if an archive has one. What a result allows says the signed list, here and on the device.

const (
	// How long a copy looks for a scanner. Without one nothing goes over, unless the group allows files that nobody has checked.
	patienceOnly  = 5 * time.Minute
	patienceNoted = 20 * time.Second

	mostFound = 5 // files that are named, of those that aren't clean

	checkWaits    = "waits" // for a scanner
	checkRuns     = "checks"
	checkPassword = "password"
)

// Found is a file that isn't clean.
type Found struct {
	Name   string `json:"name"`
	Result string `json:"result"` // scan.Threat or scan.Unchecked
	Word   string `json:"word"`   // the name of the threat, or one of the words of package scan
}

// checkOf says what counts for files with this device now: what the newest signed list says that this app knows.
func (s *Service) checkOf(x *session, r *rights, at access.Place) *files.Check {
	x.list = func() access.List {
		if in, ok := s.host.SignIn(); ok && in.Client == x.signIn {
			if k, err := s.known(in); err == nil && k.Access != nil && k.Access.Number > r.list.Number {
				return *k.Access
			}
		}
		return r.list
	}
	return &files.Check{MainKey: r.list.MainKey, Rule: func() scan.Rule { return x.list().Files(at) }, Scanner: func(keys text.Hash) (text.Pair, bool) { return x.list().Scanner(keys) }}
}

// checking gives the files of a session what counts for them.
func (x *session) checking(a *files.App) *files.App { a.Check = x.check; return a }

// toScanner is for a scan.Carrier: a link to a scanner of the signed list, which Control has chosen. Control can't put another device in its place, nor
// see what goes over.
func (s *Service) toScanner(x *session) func(context.Context, []text.ID) (*link.Conn, text.ID, error) {
	return func(ctx context.Context, not []text.ID) (*link.Conn, text.ID, error) {
		none, id := text.ID{}, x.id.Load()
		if id == nil {
			return nil, none, errNoSession
		}
		if _, err := s.rights(ctx); err != nil { // the newest list: a device takes nothing from a scanner that was just taken away
			return nil, none, err
		}
		var g papers.Granted
		l, err := s.ask(ctx, "POST", "/v1/app/sessions/"+id.String()+"/scan", papers.AskScan{Not: not}, &g)
		if err != nil {
			return nil, none, err
		}
		if l.Client != x.signIn {
			return nil, none, problem(codeSignedOut, nil)
		}
		t, err := papers.OpenTicket(l.working, g.Ticket)
		if err != nil {
			return nil, none, err
		}
		scanners := x.list().Scanners
		i := slices.IndexFunc(scanners, func(a text.AccessScanner) bool { h, err := text.Sum(a.KeyAgent); return err == nil && h == t.AgentKeys })
		if i < 0 || t.Kind != text.SessionScan || *t.For != *id {
			return nil, none, errors.New("this isn't a scanner that somebody has let in")
		}
		if err := t.ForApp(l.way.Self.ID, t.Agent, scanners[i].KeyAgent); err != nil {
			return nil, none, err
		}
		c, err := l.way.ToAgent(ctx, t, scanners[i].KeyAgent)
		return c, t.Agent, err
	}
}

// carrier is a new one for this copy, for files.Copy.Scan.
func (j *job) carrier() *scan.Carrier {
	x := j.in.x
	c := &scan.Carrier{Link: j.in.s.toScanner(x), Secret: j.secret, Found: j.finds, Tell: j.looks, Patience: patienceOnly}
	if x.check.Rule() != scan.Only {
		c.Patience = patienceNoted
	}
	j.set(func(c *Copy) { c.Scan, c.Check, c.Checked, c.Found, c.Others = "", checkRuns, 0, nil, 0 })
	j.scan, j.tried = c, map[string]string{}
	return c
}

func (j *job) looks(n scan.Now) {
	j.set(func(c *Copy) {
		if c.Checked = n.Bytes; c.Check != checkPassword {
			c.Check = map[bool]string{true: checkWaits, false: checkRuns}[n.Waits]
		}
	})
}

func (j *job) finds(name string, v scan.Verdict) {
	if v.Result == scan.Clean {
		return
	}
	j.set(func(c *Copy) {
		f := Found{escaped(name), v.Result, v.Word}
		switch {
		case v.Result == scan.Threat: // the first thing that the person has to know
			c.Found = append([]Found{f}, c.Found[:min(len(c.Found), mostFound-1)]...)
		case len(c.Found) < mostFound:
			c.Found = append(c.Found, f)
		default:
			c.Others++
		}
	})
}

// checked is called when a copy is over: which files nobody could check, and what stands there about all of them.
func (j *job) checked() {
	if j.scan == nil {
		return
	}
	for _, n := range j.scan.Never() {
		j.finds(n, scan.Not(scan.WhyNoScanner))
	}
	j.set(func(c *Copy) {
		c.Check, c.Scan = "", scan.Clean
		if len(c.Found) > 0 {
			c.Scan = c.Found[0].Result
		}
	})
	j.scan, j.said, j.tried = nil, "", nil
}

// secret asks for the password of one file after the other. What was typed last is tried first, because the archives of one copy often have the same one.
// It stays in this copy, and only as long as it runs.
func (j *job) secret(ctx context.Context, name string, left uint32) string {
	select {
	case j.asking <- struct{}{}:
		defer func() { <-j.asking }()
	case <-ctx.Done():
		return ""
	}
	if p := j.said; p != "" && j.tried[name] != p {
		j.tried[name] = p
		return p
	}
	answer := make(chan string)
	j.set(func(c *Copy) { c.Check, c.Locked, c.Tries, j.answers = checkPassword, escaped(name), left, answer })
	defer j.set(func(c *Copy) { c.Check, c.Locked, c.Tries, j.answers = checkRuns, "", 0, nil })
	select {
	case p := <-answer:
		j.said, j.tried[name] = p, p
		return p
	case <-ctx.Done():
		return ""
	}
}

// CopyPassword is the answer to the question for one. Empty: the person doesn't have it. It goes to the scanner alone, and nobody stores it.
func (s *Service) CopyPassword(id, password string) error {
	if len(password) > scan.MaxSecret {
		return &Problem{"too-long", ""}
	}
	_, j := s.job(id)
	if j == nil {
		return nil
	}
	j.in.mu.Lock()
	answers, over := j.answers, j.over
	j.in.mu.Unlock()
	if answers == nil {
		return nil
	}
	select {
	case answers <- password:
	case <-over:
	}
	return nil
}
