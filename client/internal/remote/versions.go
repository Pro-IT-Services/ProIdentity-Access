package remote

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"proidentity/remote/papers"
	"proidentity/remote/relsig"
	"proidentity/remote/text"
	"proidentity/remote/update"
)

// Which computer has which version of the agent, and whether the server keeps back a newer one (first-terminal.md, stage 11). It goes
// by what the devices have signed and by releases that this app has checked itself.

const (
	alertLate       = "device.late" // for two weeks a device hasn't got the newest version
	codeNotCompared = "device-not-compared"
)

// Updates is the page of them.
type Updates struct {
	List    uint64 `json:"list"` // as in Access
	Version string `json:"version"`
	// Problem is why the server gives out no agent: the code of a Problem, and what it says about it.
	Problem string    `json:"problem"`
	Detail  string    `json:"detail"`
	State   string    `json:"state"`   // update.Testing, Wide or Stopped
	Stopped string    `json:"stopped"` // the device that went back
	NoNews  bool      `json:"no_news"` // for 60 days this app has heard of no newer version
	Devices []Version `json:"devices"`
	// Address is where the devices ask, and Moved says that two people have signed it. Unheard are those that don't know it yet.
	Address string   `json:"address"`
	Moved   bool     `json:"moved"`
	Unheard []string `json:"unheard"`
}

type Version struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Signed  bool   `json:"signed"` // the device has signed it. Otherwise only the server says so
	Old     bool   `json:"old"`
	Trying  bool   `json:"trying"`
	Back    string `json:"back"` // a newer version that hasn't worked there
	Crashed bool   `json:"crashed"`
	Late    bool   `json:"late"`
}

func (s *Service) Updates() (Updates, error) {
	ctx, out := context.Background(), Updates{Devices: []Version{}, Unheard: []string{}}
	r, list, err := s.devices(ctx)
	if err != nil {
		return out, err
	}
	var got papers.Updates
	if _, err := s.ask(ctx, "GET", "/v1/app/updates", nil, &got); err != nil {
		return out, err
	}
	var news papers.Alerts // only for the devices' own lists
	if _, err := s.ask(ctx, "GET", fmt.Sprintf("/v1/app/alerts?after=%d", math.MaxInt64), nil, &news); err != nil {
		return out, err
	}
	newest, late, err := s.noteRelease(r, got)
	if err != nil {
		return out, err
	}
	out.List, out.Address, out.Moved = r.list.Number, r.address(), r.list.Settings.Address != nil
	switch _, err := s.genuineOr(got); {
	case err != nil:
		p, _ := errors.AsType[*Problem](err)
		out.Problem, out.Detail = p.Code, p.Detail
	default:
		out.Version, out.State, out.Stopped = got.Version, got.State, got.Stopped
	}
	out.NoNews = update.NoNews(newest, clockNow())
	lists := s.deviceAlerts(r, news.Sessions, s.beside(ctx, r), func(Alert) {})
	for _, d := range list {
		v := r.device(d)
		if !v.OK || v.target != nil {
			continue
		}
		x := Version{ID: pageID(v, d), Name: v.Name, Version: d.Agent}
		for _, l := range got.Devices {
			if l.Device == d.ID {
				x.Trying = l.Trying
			}
		}
		id := keysName(v.hash)
		if l, ok := lists[id]; ok {
			x.Version, x.Signed = l.Version, true
			if l.Back != nil && relsig.Newer(l.Back.Version, l.Version) {
				x.Back, x.Crashed = l.Back.Version, l.Back.Why == update.WhyCrashed
			}
			if out.Moved && l.Access < r.known.AddressAt {
				out.Unheard = append(out.Unheard, v.Name)
			}
		} else if out.Moved {
			out.Unheard = append(out.Unheard, v.Name)
		}
		x.Old = newest != nil && relsig.Newer(newest.Version, x.Version)
		_, x.Late = late[id].Look(x.Version, newest, clockNow())
		out.Devices = append(out.Devices, x)
	}
	slices.SortFunc(out.Devices, func(a, b Version) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	slices.Sort(out.Unheard)
	return out, nil
}

func (s *Service) genuineOr(got papers.Updates) (*relsig.AgentRelease, error) {
	if len(got.Release) == 0 {
		return nil, &Problem{papers.CodeNoAgents, got.Trouble}
	}
	return s.genuine(papers.Released{Release: got.Release, Signatures: got.Signatures})
}

// noteRelease remembers the newest release that this app has checked itself, on whatever server.
func (s *Service) noteRelease(r *rights, got papers.Updates) (newest *relsig.AgentRelease, late map[string]update.Late, err error) {
	var shown *papers.Released
	if len(got.Release) > 0 {
		shown = &papers.Released{Release: got.Release, Signatures: got.Signatures}
	}
	newest, err = s.memory.newestAgent(shown)
	return newest, r.known.Late, err
}

// versionAlerts are for everybody who may confirm changes: a device that went back to the version before, and one that gets no updates although
// it is there. One that shows no fresh list is silent, and that is another alert.
func (r *rights) versionAlerts(lists map[string]deviceList, newest *relsig.AgentRelease, add func(Alert)) (late map[string]update.Late) {
	late, now := map[string]update.Late{}, clockNow()
	if update.NoNews(newest, now) && len(lists) > 0 { // often there is none, but a server that hides it from everybody looks the same
		add(Alert{ID: "news/" + newest.Version, At: now.Unix(), Kind: alertNoNews, Version: newest.Version})
	}
	for id, before := range r.known.Late { // the server may hide a list for a while
		late[id] = before
	}
	for id, l := range lists {
		if b := l.Back; b != nil && text.CheckName(b.Version) == nil {
			add(Alert{ID: fmt.Sprintf("back %s/%s-%d", id, b.Version, b.At), At: int64(b.At), Kind: papers.AlertBack, Device: l.name, Version: b.Version})
		}
		next, held := late[id].Look(l.Version, newest, now)
		if next == (update.Late{}) {
			delete(late, id)
			continue
		}
		late[id] = next
		if fresh := now.Unix()-int64(l.Made) < int64(silentAfter/time.Second); held && fresh {
			add(Alert{ID: fmt.Sprintf("late %s/%d", id, next.Since), At: now.Unix(), Kind: alertLate, Device: l.name, Version: l.Version})
		}
	}
	for id := range late {
		if _, in := r.known.Confirmed[id]; !in {
			delete(late, id)
		}
	}
	return late
}

// UpdateNow gives the new version to all computers: at once, without a test group and without the hours of their groups, or after one of them went
// back. Each computer checks it itself.
func (s *Service) UpdateNow(goOn bool) error {
	_, err := s.ask(context.Background(), "POST", "/v1/app/updates", papers.SetUpdates{Now: !goOn, GoOn: goOn}, nil)
	return err
}

// SetAddress says where the devices ask from now on, before the server moves. Empty: as in their installer.
func (s *Service) SetAddress(list uint64, address string) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		now := *r.list.Settings
		now.Address = nil
		if address = strings.TrimSuffix(strings.TrimSpace(address), "/"); address != "" {
			if !strings.Contains(address, "://") {
				address = "https://" + address
			}
			if err := papers.CheckAddress(address); err != nil {
				return problem(codeMoved, err)
			}
			if err := s.mayGoTo(r.SignIn, address); err != nil {
				return err
			}
			now.Address = &address
		}
		c.Settings = &now
		return nil
	})
}

const codeMoved = "server-address" // this isn't an address like https://vpn.example.com
