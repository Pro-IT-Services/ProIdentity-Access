package remote

import (
	"context"
	"net/http"
	"slices"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/files"
	"proidentity/remote/papers"
	"proidentity/remote/scan"
	"proidentity/remote/scan/fakescanner"
	"proidentity/remote/text"
	"proidentity/remote/way"
)

// scanner is a made-up one behind the stand-in's relay.
type scanner struct {
	*fakescanner.Scanner
	way   way.Way
	entry text.AccessDevice
	lies  func(*text.TicketSession)
	shown papers.Scanner
}

// addScanner lets one in, and from then on files are checked everywhere.
func (s *standIn) addScanner(name string) *scanner {
	w, keys := s.agent()
	x := &scanner{way: w, entry: text.AccessDevice{KeyAgent: keys, Name: name, Group: s.list.Groups[0].ID, Compared: true}}
	h := must(access.HashOf(x.entry))
	x.Scanner = &fakescanner.Scanner{MainKey: s.Working.MainKey, Keys: h.Keys, Key: w.Key}
	s.step(s.people["anna"], func(c *text.ApprovalAccess) {
		c.Devices = []text.AccessDeviceHash{h}
		*c = s.list.AddScanner(*c, x.entry)
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	x.shown = papers.Scanner{Agent: w.Self.ID, Device: name, Keys: must(text.Bytes(keys)), Connected: true}
	s.scanners = append(s.scanners, x)
	s.devices = append(s.devices, &device{way: w, keys: keys, Device: papers.Device{ID: w.Self.ID, Name: name, Computer: "scan01", System: "linux-amd64", Connected: true, LastSeen: time.Now().Unix(),
		Keys: must(text.Bytes(keys)), Entry: must(text.Bytes(x.entry))}})
	return x
}

// check is what the agent asks its own list.
func (s *standIn) check(d *device, with *access.Target) *files.Check {
	place := access.Place{Keys: must(text.Sum(d.keys)), Group: s.list.Groups[0].ID}
	if with != nil {
		place = with.Place()
	}
	list := func() access.List { s.mu.Lock(); defer s.mu.Unlock(); return *s.list }
	return &files.Check{MainKey: s.Working.MainKey, Rule: func() scan.Rule { return list().Files(place) }, Scanner: func(h text.Hash) (text.Pair, bool) { return list().Scanner(h) }}
}

func (s *standIn) scanCalls(call func(string, func(http.ResponseWriter, *http.Request, appOf))) {
	call("GET /v1/app/scanners", func(w http.ResponseWriter, _ *http.Request, _ appOf) {
		list := []papers.Scanner{}
		for _, x := range s.scanners {
			list = append(list, x.shown)
		}
		answer(w, list)
	})
	call("POST /v1/app/sessions/{id}/scan", func(w http.ResponseWriter, r *http.Request, a appOf) {
		q, ok := got[papers.AskScan](w, r)
		if !ok {
			return
		}
		id := must(text.ParseID(r.PathValue("id")))
		i := slices.IndexFunc(s.scanners, func(x *scanner) bool { return x.shown.Connected && !slices.Contains(q.Not, x.way.Self.ID) })
		if o := s.open[id]; o == nil || o.Ticket.Person != a.ID || i < 0 {
			refuse(w, 409, papers.CodeNoScanner)
			return
		}
		x, now := s.scanners[i], uint64(time.Now().Unix())
		t := s.open[id].Ticket.TicketSession
		t = text.TicketSession{MainKey: t.MainKey, List: t.List, Session: papers.NewID(), AgentValue: text.Random{1}, Agent: x.way.Self.ID, AgentKeys: x.Keys, Device: x.entry.Name, App: t.App, AppKeys: t.AppKeys, Computer: t.Computer,
			Person: t.Person, Username: t.Username, Kind: text.SessionScan, For: &id, Access: s.list.Number, Asked: now, Made: now, Until: now + 3600}
		if x.lies != nil {
			x.lies(&t)
		}
		signed := s.signed(t)
		if ticket, err := papers.OpenTicket(s.Working, signed); err == nil {
			go func() {
				if c, err := x.way.ToApp(context.Background(), ticket); err == nil {
					_ = x.Serve(context.Background(), c)
				}
			}()
		}
		answer(w, papers.Granted{Ticket: signed})
	})
}
