package remote

import (
	"context"
	"errors"

	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Running is one line of the list of all running connections.
type Running struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"`    // text.Session…
	Name     string   `json:"name"`    // of the device
	Through  string   `json:"through"` // name of the one that reaches it, if it has no program of ours
	Username string   `json:"username"`
	Computer string   `json:"computer"`
	Since    int64    `json:"since"`
	Watchers []string `json:"watchers"`
	Gap      bool     `json:"gap"`   // it can't be recorded now
	Mine     bool     `json:"mine"`  // it runs in this app
	Watch    bool     `json:"watch"` // this person may watch it
	// Asks: somebody has to say yes to that first, by a rule, and these can. None: nobody is left. Not there: it needs nobody.
	Asks *[]string `json:"asks,omitempty"`
}

// runs is a running connection with its device, as somebody has confirmed it.
type runs struct {
	papers.Running
	device *papers.Device
}

// Running lists all running connections of the server.
func (s *Service) Running() ([]Running, error) {
	ctx := context.Background()
	r, devices, err := s.devices(ctx)
	if err != nil {
		return nil, err
	}
	var got []papers.Running
	if _, err := s.ask(ctx, "GET", "/v1/app/sessions", nil, &got); err != nil {
		return nil, err
	}
	mine := map[string]bool{}
	s.sessionsMu.Lock()
	for _, x := range s.sessions {
		if id := x.id.Load(); id != nil {
			mine[id.String()] = true
		}
	}
	s.sessionsMu.Unlock()
	running, out := map[string]runs{}, []Running{}
	for _, x := range got {
		id, one := x.Session.String(), runs{Running: x}
		v := Running{ID: id, Kind: x.Kind, Name: x.Device, Through: x.Through, Username: x.Username, Computer: x.Computer, Since: x.Since,
			Watchers: append([]string{}, x.Watchers...), Gap: x.Gap, Mine: mine[id]}
		for _, d := range devices {
			if d.ID != x.Agent {
				continue
			}
			if c := r.device(d); c.OK {
				v.Name, v.Watch = c.Name, x.Kind != text.SessionWatch && r.may(c.place(), text.SessionWatch)
				if v.Watch {
					one.device = &d
					if asks := r.list.Asks(r.me.ID, c.place(), text.SessionWatch); len(asks.Rules) > 0 {
						who := append([]string{}, r.asked(asks)...)
						v.Asks = &who
					}
				}
				if c.target != nil {
					v.Through = r.nameOf(c.target.Through, devices)
				}
			}
		}
		running[id] = one
		out = append(out, v)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.running = running
	return out, nil
}

// may says whether this person has a right on a device now, also one that needs somebody's yes.
func (r *rights) may(at access.Place, kind string) bool {
	_, ok := r.list.MayOn(r.me.ID, at, kind)
	return ok
}

// End ends a running connection of anybody. The person there reads who it was.
func (s *Service) End(id string) error {
	if _, err := text.ParseID(id); err != nil { // it becomes part of the address
		return problem(codeGone, err)
	}
	_, err := s.ask(context.Background(), "POST", "/v1/app/sessions/"+id+"/end", nil, nil)
	return gone(err)
}

// codeGone: the connection has ended meanwhile, or the recording was deleted.
const codeGone = "gone"

// gone is for calls that name a connection or a recording and not a device.
func gone(err error) error {
	if p, ok := errors.AsType[*Problem](err); ok && p.Code == papers.CodeNotFound {
		return &Problem{codeGone, ""}
	}
	return err
}
