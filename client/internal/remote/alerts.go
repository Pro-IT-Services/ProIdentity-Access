package remote

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/recording"
	"proidentity/remote/text"
)

// What everybody who may confirm changes has to know (first-terminal.md, stage 10). The app takes it from what people
// and devices have signed, and only what nobody signs from the server. It keeps each alert until the person has seen it.

const (
	alertFallen = "access.fallen" // a change that waited has lost its ground. Beside papers.Alert…
	alertSilent = "device.silent" // for a day there was no new list of sessions of a device, or only a false one
	alertApart  = "device.apart"  // a device knows changes of who may do what that the server doesn't show this app
	alertBehind = "device.behind" // and for a day a device has not known what this app knows
	alertAhead  = "device.ahead"  // a device's list of sessions is from the future, so nobody could see how old it is
	alertLike   = "device.like"   // a device shows the same certificate as a critical one, or the same SSH host key, and needs fewer others

	alertNoNews = "agent.old"     // for 60 days this app has heard of no newer version of the agent

	alertsEvery = time.Minute
	silentAfter = 24 * time.Hour
	mostAlerts  = 1000 // from the steps that people have signed
	mostOfOne   = 100  // from the server, or from one device, so that neither can push out others
)

var clockNow = time.Now // replaced in a test, which can't wait for a day

// Alert is one of them. There is no code in it, and nothing that could be approved.
type Alert struct {
	ID      string        `json:"id"` // who says it, "/", and what it is
	At      int64         `json:"at"`
	Kind    string        `json:"kind"`
	Who     []string      `json:"who,omitempty"`     // usernames. None: the recovery file, or the server says it
	Of      string        `json:"of,omitempty"`      // who had proposed the change that was refused. With alertLike the critical device, with papers.AlertThreat its name, with papers.AlertScanner why
	Device  string        `json:"device,omitempty"`  // its name
	Version string        `json:"version,omitempty"` // of the agent: one that hasn't worked, or an old one
	Facts   []access.Fact `json:"facts,omitempty"`   // what has changed, or would have
	Part    bool          `json:"part,omitempty"`    // there is more to it that this app has no words for
	Seen    bool          `json:"seen"`
}

// told is what a step means for the person me: all of it if this one may confirm changes before or after it, otherwise
// only what became of his own changes. by has signed it.
func (s *Service) told(me string, old, now access.List, by string, step papers.Step, entry func(text.AccessDeviceHash) (access.Entry, bool)) (list []Alert) {
	before, _ := old.Person(me)
	after, _ := now.Person(me)
	manages := before.Manages || after.Manages
	what := []byte(step.Text)
	if step.Whole != nil {
		what = step.Whole.Text
	}
	s.mu.Lock()
	seen := s.signed[sha256.Sum256(what)] // this app has just done it
	s.mu.Unlock()
	name := func(id string) string {
		if p, ok := old.Person(id); ok {
			return p.Username
		}
		return id
	}
	add := func(kind string, who []string, of string, facts []access.Fact, err error) {
		if len(facts) > 0 || err != nil {
			list = append(list, Alert{ID: fmt.Sprintf("step/%d-%d", now.Number, len(list)), At: int64(now.Made), Kind: kind, Who: who, Of: of, Facts: withoutCodes(facts), Part: err != nil, Seen: seen})
		}
	}
	var c text.ApprovalAccess
	if step.Whole == nil {
		c, _ = text.Read[text.ApprovalAccess](step.Text)
	}
	var who []string
	if by != "" {
		who = []string{name(by)}
	}
	for _, w := range old.Waiting {
		still := slices.ContainsFunc(now.Waiting, func(o access.Waiting) bool { return o.Change.Number == w.Change.Number })
		answered := c.Answer != nil && c.Answer.Number == w.Change.Number
		facts, err := old.Facts(w.Change, entry)
		switch {
		case still:
		case answered && c.Answer.Yes:
			who = nil
			for _, id := range append(slices.Clone(w.By), by) {
				if n := name(id); !slices.Contains(who, n) { // one admin has looked twice
					who = append(who, n)
				}
			}
		case !manages && w.By[0] != me:
		case answered:
			add(papers.AlertRefused, who, name(w.By[0]), facts, err)
		default:
			add(alertFallen, nil, name(w.By[0]), facts, err)
		}
	}
	if manages {
		facts, err := access.Between(old, now, entry)
		add(papers.AlertChanged, who, "", facts, err)
	}
	return list
}

// withoutCodes: comparing a code in an alert would prove nothing. Only a device without a name keeps its own.
func withoutCodes(facts []access.Fact) []access.Fact {
	facts = slices.Clone(facts)
	for i, f := range facts {
		if f.What != access.FactDevice && f.What != access.FactCritical && f.What != access.FactLimited && f.What != access.FactRule || f.Name != "" {
			facts[i].Code = ""
		}
	}
	return facts
}

// ofDevice says whether a fact names a device, or gives its code.
func ofDevice(f access.Fact) bool {
	return slices.Contains([]string{access.FactDevice, access.FactCritical, access.FactLimited, access.FactRule, access.FactScanner}, f.What) || f.What == access.FactCompared && f.Who == ""
}

// from is who says it: people with their signed steps, a device with its signed list, or the server.
func (a Alert) from() string { from, _, _ := strings.Cut(a.ID, "/"); return from }

// tell adds what isn't there yet. If one says too much, only what the same one has said goes, first what was seen, then the
// oldest.
func (k *told) tell(list []Alert) {
	for _, a := range list {
		if slices.ContainsFunc(k.Alerts, func(o Alert) bool { return o.ID == a.ID }) {
			continue
		}
		k.Alerts = append(k.Alerts, a)
		n, first, seen := 0, -1, -1
		for i, o := range k.Alerts {
			if o.from() != a.from() {
				continue
			}
			if n++; first < 0 {
				first = i
			}
			if o.Seen && seen < 0 {
				seen = i
			}
		}
		if n > mostOfOne && a.from() != "step" || n > mostAlerts {
			i := cmp.Or(max(seen, 0), first)
			k.Alerts = slices.Delete(k.Alerts, i, i+1)
		}
	}
	old := time.Now().Add(-recording.Keep - 24*time.Hour).Unix()
	k.Alerts = slices.DeleteFunc(k.Alerts, func(a Alert) bool { return a.Seen && a.At < old })
}

// alerts are those of a person on a server, the newest first.
func (m *memory) alerts(address, person string) ([]Alert, error) {
	k, err := m.server(address)
	if err != nil || k == nil {
		return []Alert{}, err
	}
	list := append([]Alert{}, k.person(person).Alerts...)
	slices.Reverse(list) // as they came: the time in a step is only the word of who has signed it
	return list, nil
}

// SeenAlerts are those that the page has shown. Others may have come meanwhile.
func (s *Service) SeenAlerts(ids []string) error {
	r, err := s.rights(context.Background())
	if err != nil {
		return err
	}
	return s.memory.change(func(f *memoryFile) error {
		if k := f.Servers[r.Address]; k != nil {
			mine := k.person(r.me.ID).Alerts
			for i, a := range mine {
				mine[i].Seen = a.Seen || slices.Contains(ids, a.ID)
			}
		}
		return nil
	})
}

// fetchAlerts looks at the devices' own lists of sessions, and takes from the server what nobody signs.
func (s *Service) fetchAlerts(ctx context.Context, r *rights, look *beside) error {
	s.mu.Lock()
	early, before := time.Since(s.alerted) < alertsEvery, s.noAlerts
	s.mu.Unlock()
	if early {
		return before
	}
	mine := r.known.person(r.me.ID)
	var got papers.Alerts
	_, fails := s.ask(ctx, "GET", fmt.Sprintf("/v1/app/alerts?after=%d", mine.Last), nil, &got)
	if fails != nil { // as if there were nothing: a server that never answers this is noticed after a day, too
		got = papers.Alerts{}
	}
	now := clockNow()
	var list []Alert
	add := func(a Alert) { // the first time, what is older than a day was told to others
		a.Seen = a.Seen || mine.Asked == 0 && now.Unix()-a.At > int64(silentAfter/time.Second)
		list = append(list, a)
	}
	lists := s.deviceAlerts(r, got.Sessions, look, add)
	missing := map[string]int64{} // since when nothing signed is shown of a device
	eset := s.scannerAlerts(ctx, r, look, missing, add)
	apart := r.apart(lists)
	list = append(list, apart.alerts...)
	var release papers.Updates
	if fails == nil {
		_, fails = s.ask(ctx, "GET", "/v1/app/updates", nil, &release)
	}
	newest, _, err := s.noteRelease(r, release)
	if err != nil {
		return err
	}
	late := r.versionAlerts(lists, newest, add)

	// Which devices there are says the signed list. One whose list the server doesn't show is noticed after a day.
	for _, h := range r.list.Devices {
		id := keysName(h.Keys)
		l, shows := lists[id]
		at := int64(l.Made)
		if e, ok := look.entry(h); ok && e.Address != "" { // another one records for it
			continue
		}
		if r.scans(h.Keys) { // it has no sessions, and its own reports (scannerAlerts)
			continue
		}
		if !shows {
			since := cmp.Or(r.known.NoList[id], now.Unix())
			if missing[id], at = since, int64(r.known.Confirmed[id]); now.Unix()-since < int64(silentAfter/time.Second) {
				continue
			}
		} else if at-now.Unix() > int64(silentAfter/time.Second) {
			list = append(list, Alert{ID: "ahead " + id + "/", At: now.Unix(), Kind: alertAhead, Device: look.name(r.list, h.Keys)})
			continue
		} else if now.Unix()-at < int64(silentAfter/time.Second) {
			continue
		}
		list = append(list, Alert{ID: fmt.Sprintf("silent %s/%d", id, at), At: cmp.Or(at, now.Unix()), Kind: alertSilent, Device: look.name(r.list, h.Keys)})
	}
	// What was found shows only after everybody has agreed that two entries are the same device, or two of one model.
	all, _ := look.targets(r.list)
	for _, t := range all {
		for _, o := range all {
			if r.list.Others(t.Stands.Keys) < r.list.Others(o.Stands.Keys) && t.Like(o) {
				list = append(list, Alert{ID: "like/" + keysName(t.Stands.Keys) + "-" + keysName(o.Stands.Keys), At: now.Unix(), Kind: alertLike, Device: t.Name, Of: o.Name})
			}
		}
	}
	if r.got.Newer > 0 {
		list = append(list, Alert{ID: fmt.Sprintf("server/older-%d", r.got.Newer), At: now.Unix(), Kind: papers.AlertOlder, Device: r.got.NewerOn, Who: r.got.NewerBy})
	}
	last := mine.Last
	for _, a := range slices.Backward(got.Alerts) { // the newest comes first
		if last = max(last, a.ID); a.ID <= mine.Last {
			continue
		}
		switch a.Kind {
		case papers.AlertNobody: // a rule: Who couldn't connect to Device, because nobody is left who could say yes
			add(Alert{ID: fmt.Sprintf("server/%d", a.ID), At: a.At, Kind: a.Kind, Who: []string{a.Username}, Device: a.Device})
		case papers.AlertPhone, papers.AlertReset:
			add(Alert{ID: fmt.Sprintf("server/%d", a.ID), At: a.At, Kind: a.Kind, Who: []string{a.Username}, Device: a.Computer})
		case papers.AlertStopped, papers.AlertAgents, papers.AlertCleared, papers.AlertFull, papers.AlertPermit:
			add(Alert{ID: fmt.Sprintf("server/%d", a.ID), At: a.At, Kind: a.Kind, Device: a.Device})
		case papers.AlertSwitched, papers.AlertOff, papers.AlertOutside:
			x := Alert{ID: fmt.Sprintf("server/%d", a.ID), At: a.At, Kind: a.Kind}
			if a.Username != "" {
				x.Who = []string{a.Username}
			}
			add(x)
		}
	}
	err = s.memory.change(func(f *memoryFile) error {
		if k := f.Servers[r.Address]; k != nil {
			p := k.person(r.me.ID)
			p.tell(list)
			p.Last, p.Asked, k.NoList, k.Eset, k.Apart, k.Late = last, cmp.Or(p.Asked, now.Unix()), missing, eset, apart.noted, late
			for id, l := range lists {
				k.seen(id, l.RecordingSessions)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerted, s.noAlerts = time.Now(), fails
	return fails
}

// deviceList is a device's own list of its sessions that counts.
type deviceList struct {
	text.RecordingSessions
	name string
}

// apart says which devices know another list of who may do what than this app, on their own signed word. The server could hide steps
// from a colleague that it shows to the devices, or from a device, and together with one who may confirm it could show each of them
// other ones with the same numbers. What somebody changes just now comes to everybody a moment later, so whoever is behind is only
// noted at first.
type apart struct {
	noted  map[string]differs
	alerts []Alert
}

func (r *rights) apart(lists map[string]deviceList) apart {
	a, now := apart{noted: maps.Clone(r.known.Apart)}, r.list.Number
	if a.noted == nil {
		a.noted = map[string]differs{}
	}
	tell := func(kind, id string, number uint64, l deviceList) {
		a.alerts = append(a.alerts, Alert{ID: fmt.Sprintf("%s %s/%d", kind, id, number), At: clockNow().Unix(), Kind: kind, Device: l.name})
	}
	other := func(number uint64, step string) bool { // than the one that has led to the list that is known here
		mine := r.known.Steps[number]
		if number == now {
			mine = keysName(r.list.Hash)
		}
		return mine != "" && step != "" && mine != step
	}
	for id, l := range lists {
		was, noted := a.noted[id]
		step := keysName(l.Step)
		switch {
		case other(l.Access, step) || other(was.List, was.Step):
			tell(alertApart, id, l.Access, l)
		case l.Access == now:
			delete(a.noted, id)
		case !noted || min(l.Access, now) >= was.List: // whoever was behind has come so far since
			if a.noted[id] = (differs{now, "", clockNow().Unix(), l.Number}); l.Access > now {
				a.noted[id] = differs{l.Access, step, clockNow().Unix(), l.Number}
			}
		case l.Access > now:
			tell(alertApart, id, l.Access, l)
		case l.Number > was.Number: // a new list since the last look. One that is only switched off is alertSilent
			if was.Number = l.Number; clockNow().Unix()-was.Since > int64(silentAfter/time.Second) {
				tell(alertBehind, id, was.List, l)
			}
			a.noted[id] = was
		}
	}
	return a
}

// deviceAlerts reads the devices' own signed lists: who has opened a critical device alone, and what wasn't recorded. It gives
// those that count, by keys hash.
func (s *Service) deviceAlerts(r *rights, got []papers.DeviceSessions, look *beside, add func(Alert)) (lists map[string]deviceList) {
	lists = map[string]deviceList{}
	for _, d := range got {
		keys, id, ok := r.known.device(d.Keys)
		if !ok {
			continue
		}
		l, err := signedSessions(keys, d.Agent, r.known.Lists[id], d.Signed)
		if err != nil {
			continue // as if there were none
		}
		sum, _ := text.Sum(keys)
		name := look.name(r.list, sum)
		lists[id] = deviceList{l, name}
		for _, x := range l.Sessions {
			if x.Alone != nil {
				s.mu.Lock()
				here := s.touched[x.Session]
				s.mu.Unlock()
				add(Alert{ID: "alone " + id + "/" + x.Session.String(), At: int64(x.Began), Kind: papers.AlertAlone, Who: r.usernames([]string{*x.Alone}), Device: name, Seen: here})
			}
			if x.Failed {
				add(Alert{ID: "failed " + id + "/" + x.Session.String(), At: int64(x.Began), Kind: papers.AlertRecording, Device: name})
			}
			if x.Threat != nil {
				add(Alert{ID: threatID(x.Session, *x.Threat), At: int64(x.Began), Kind: papers.AlertThreat, Device: name, Of: escaped(*x.Threat)})
			}
		}
	}
	return lists
}
