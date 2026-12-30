package remote

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// What Control does since stage 10: changes that wait, connections with critical devices, and questions for access.

// connecting is a connection that the person has approved and that waits for others.
type connecting struct {
	asked    papers.AskedConnection
	approval papers.Approval
	person   string
	others   []papers.Approval
	no       string // who has said it
}

// mayLetIn: the second person who may confirm changes comes only after somebody has typed the code of the key on
// the server.
func (s *standIn) mayLetIn(n papers.NewStep) bool {
	c, err := text.Read[text.ApprovalAccess](n.Text)
	if n.Whole != nil || err != nil || s.list.Two || s.list.Settings.OneAdmin || c.Waits || len(c.People) != 1 || !c.People[0].Manages {
		return true
	}
	if _, in := s.list.Person(c.People[0].ID); in {
		return true
	}
	return slices.ContainsFunc(s.asks, func(w papers.WaitingKey) bool {
		p := c.People[0]
		return w.Root && (len(p.Keys) > 0 && s.isKey(w, p.Keys[0]) || len(p.Computers) > 0 && s.isComputer(w, p.Computers[0]))
	})
}

// counts keeps what lies beside a step that waits. If one counts now, it gives that back, otherwise nothing.
func (s *standIn) counts(n papers.NewStep) papers.NewStep {
	defer maps.DeleteFunc(s.besides, func(number uint64, _ papers.NewStep) bool {
		return !slices.ContainsFunc(s.list.Waiting, func(w access.Waiting) bool { return w.Change.Number == number })
	})
	if n.Whole != nil {
		return n
	}
	c := must(text.Read[text.ApprovalAccess](n.Text))
	waits := func(number uint64) bool {
		return slices.ContainsFunc(s.list.Waiting, func(w access.Waiting) bool { return w.Change.Number == number })
	}
	switch {
	case c.Answer == nil && waits(c.Number):
		s.besides[c.Number] = n
	case c.Answer == nil || c.Answer.Yes && !waits(c.Answer.Number):
		if c.Answer != nil {
			return s.besides[c.Answer.Number]
		}
		return n
	}
	return papers.NewStep{}
}

// waitsForOthers answers for a connection with a critical device as long as others are missing.
func (s *standIn) waitsForOthers(w http.ResponseWriter, id text.ID, t text.TicketSession, a papers.Approval) bool {
	c := s.connects[id]
	if c != nil && c.no != "" {
		w.WriteHeader(403)
		answer(w, papers.Error{Code: papers.CodeRefused, Error: fmt.Sprintf("%q has said no", c.no)})
		return true
	}
	if c == nil {
		c = &connecting{approval: a, person: t.Person, asked: papers.AskedConnection{Session: id, Text: must(text.Bytes(access.Connection(t))), Approval: a, Until: time.Now().Add(15 * time.Minute).Unix()}}
	}
	d := s.byID(t.Agent)
	at, through := s.placeOf(t)
	by, err := s.list.AllowsThrough(s.policy, must(s.list.Device(d.Entry)), through, t, a, c.others...)
	if !errors.Is(err, access.ErrOthers) {
		return false
	}
	s.connects[id] = c
	out := papers.Missing{Others: len(by.Agreed) + s.list.Lacks(s.list.Asks(t.Person, at, t.Kind, t.Abilities...), by.Agreed), Agreed: []string{}, Until: c.asked.Until}
	for _, p := range by.Agreed {
		out.Agreed = append(out.Agreed, p.Username)
	}
	w.WriteHeader(202)
	answer(w, out)
	return true
}

// placeOf is where a session is.
func (s *standIn) placeOf(t text.TicketSession) (at access.Place, through *access.Target) {
	d := s.byID(t.Agent)
	at = must(access.PlaceOf(must(s.list.Device(d.Entry))))
	for _, x := range s.behind(d) {
		if t.Target != nil && x.Stands.Entry == t.Target.Entry {
			at, through = x.Place(), &x
		}
	}
	return at, through
}

func (s *standIn) waitingCalls(call func(string, func(http.ResponseWriter, *http.Request, appOf))) {
	manages := func(a appOf) bool { p, _ := s.list.Person(a.ID); return p.Manages }
	mayAgree := func(a appOf, id text.ID) bool {
		t, waits := s.pending[id]
		if !waits {
			return false
		}
		at, _ := s.placeOf(t)
		return s.list.MayAgree(a.ID, at, access.Connection(t))
	}
	call("GET /v1/app/asks", func(w http.ResponseWriter, _ *http.Request, a appOf) {
		if s.NoNews != "" {
			refuse(w, 500, s.NoNews)
			return
		}
		out := papers.Asks{Connections: []papers.AskedConnection{}, Limited: []papers.AskedLimited{}}
		for id, c := range s.connects {
			if c.no == "" && (mayAgree(a, id) || s.tellsAll) {
				out.Connections = append(out.Connections, c.asked)
			}
		}
		for _, x := range s.wanted {
			if manages(a) || x.Person == a.ID {
				out.Limited = append(out.Limited, x)
			}
		}
		answer(w, out)
	})
	call("POST /v1/app/asks", func(w http.ResponseWriter, r *http.Request, a appOf) {
		q, ok := got[papers.AskLimited](w, r)
		if !ok {
			return
		}
		if s.NoAsks != nil {
			w.WriteHeader(429)
			answer(w, s.NoAsks)
			return
		}
		s.wanted = slices.DeleteFunc(s.wanted, func(x papers.AskedLimited) bool { return x.Person == a.ID && x.Device == q.Device })
		s.wanted = append(s.wanted, papers.AskedLimited{ID: papers.NewID(), Person: a.ID, Username: a.Username, Asked: time.Now().Unix(), AskLimited: q})
		w.WriteHeader(204)
	})
	call("POST /v1/app/asks/{id}/refuse", func(w http.ResponseWriter, r *http.Request, a appOf) {
		n := len(s.wanted)
		s.wanted = slices.DeleteFunc(s.wanted, func(x papers.AskedLimited) bool {
			return x.ID.String() == r.PathValue("id") && (manages(a) || x.Person == a.ID)
		})
		if len(s.wanted) == n {
			refuse(w, 409, papers.CodeGone)
			return
		}
		w.WriteHeader(204)
	})
	of := func(f func(http.ResponseWriter, *http.Request, appOf, *connecting)) func(http.ResponseWriter, *http.Request, appOf) {
		return func(w http.ResponseWriter, r *http.Request, a appOf) {
			if id := must(text.ParseID(r.PathValue("id"))); s.connects[id] == nil || s.connects[id].no != "" || !mayAgree(a, id) {
				refuse(w, 409, papers.CodeGone)
			} else {
				f(w, r, a, s.connects[id])
			}
		}
	}
	call("POST /v1/app/sessions/{id}/agree", of(func(w http.ResponseWriter, r *http.Request, _ appOf, c *connecting) {
		if yes, ok := got[papers.Approval](w, r); ok && s.codeCounts(w, r, &yes) {
			c.others = append(c.others, yes)
			w.WriteHeader(204)
		}
	}))
	call("POST /v1/app/sessions/{id}/agree/phone", of(func(w http.ResponseWriter, r *http.Request, a appOf, c *connecting) {
		id := r.PathValue("id")
		s.ring(w, a, "agree "+id, must(s.list.OnPhone(a.ID, access.Connection(s.pending[must(text.ParseID(id))]))), func(w http.ResponseWriter, yes papers.Approval) {
			c.others = append(c.others, yes)
			w.WriteHeader(204)
		})
	}))
	call("GET /v1/app/sessions/{id}/agree", func(w http.ResponseWriter, r *http.Request, a appOf) { s.rung(w, a, "agree "+r.PathValue("id")) })
	call("POST /v1/app/sessions/{id}/refuse", of(func(w http.ResponseWriter, _ *http.Request, a appOf, c *connecting) {
		c.no = a.Username
		w.WriteHeader(204)
	}))
	call("GET /v1/app/alerts", func(w http.ResponseWriter, r *http.Request, a appOf) {
		if !manages(a) || s.NoNews != "" {
			refuse(w, 403, papers.CodeNotAllowed)
			return
		}
		after, _ := strconv.ParseInt(r.FormValue("after"), 10, 64)
		out := papers.Alerts{Alerts: slices.DeleteFunc(slices.Clone(s.alerts), func(x papers.Alert) bool { return x.ID <= after })}
		for id, signed := range s.sessions {
			if d := s.byID(id); d != nil {
				out.Sessions = append(out.Sessions, papers.DeviceSessions{Agent: id, Device: d.Name, Keys: d.Keys, Signed: signed})
			}
		}
		answer(w, out)
	})
}

// says are the facts of a change in one line each, for tests.
func says(d Draft) string {
	var out []string
	for _, f := range d.Facts {
		sign := "-"
		if f.More {
			sign = "+"
		}
		out = append(out, strings.TrimSpace(sign+f.What+" "+f.Who+" "+f.Name+" "+strings.Join(f.Kinds, ",")))
	}
	return strings.Join(out, "; ")
}
