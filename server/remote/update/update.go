// Package update decides about new versions of the agent: which one a device takes, when it changes to it, when it goes
// back, to whom the server offers one, and when an app says that a device doesn't get any. It opens no connections and
// changes nothing by itself, so every rule stands in one place and has a test.
//
// Nobody relies on the server. The agent, which has the network, loads a release and checks it. Then a part of the
// program that has more rights and no network checks everything once more (State.Takes) and puts the files where nobody but
// root or SYSTEM can change them. The starter runs what State.Start says.
package update

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"

	"proidentity/remote/relsig"
	"proidentity/remote/text"
)

// Version of this program. release.ps1 writes it, only when something in the agent has changed. Tests build others with
// -ldflags "-X proidentity/remote/update.Version=0.9.9".
var Version = "0.8.0"

var (
	ErrNotNewer = errors.New("update: this version isn't newer than the one that runs")
	ErrLowest   = errors.New("update: this version is older than the oldest one that may run")
	ErrBad      = errors.New("update: this version has just failed here. It is tried again a day later")
	ErrWindows  = errors.New("update: this version needs a newer Windows")
)

const (
	crashes      = 3                // of a new version, then the one before comes back
	neverLinked  = 15 * time.Minute // without a connection, while the server says that it works
	oldLinks     = 10 * time.Minute // for the one before to show that it isn't the network
	proven       = 24 * time.Hour   // of running, after the first connection
	again        = 24 * time.Hour   // until a version that has failed is tried once more
	WhyCrashed   = "crashed"
	WhyNoLink    = "not-connected"
	hoursAtMost  = 7 * 24 * time.Hour // a device that is never on in its hours changes at any time then
	lateFor      = 14 * 24 * time.Hour
	withoutNews  = 60 * 24 * time.Hour
	testDevices  = 20 // one of so many tries a new version first, if there is no test group
	testDuration = 24 * time.Hour
)

// State is the starter's file, where only root or SYSTEM writes. Versions are names of folders beside the installed
// program, which never changes and is the last one that is still there when all else is damaged.
type State struct {
	Installed string           `json:"installed"`
	Current   string           `json:"current"`            // has proven itself
	Previous  string           `json:"previous,omitempty"` // had proven itself before
	Taken     *Taken           `json:"taken,omitempty"`    // checked, and starts with Switch
	Trying    *Trying          `json:"trying,omitempty"`
	Lowest    string           `json:"lowest"` // nothing below it ever has a connection again. "0.0.0": all may
	Bad       *text.WentBack   `json:"bad,omitempty"`
	Keys      int64            `json:"keys,omitempty"`   // number of the newest list of release keys that was shown here (relsig.Keys)
	Linked    bool             `json:"linked,omitempty"` // the agent has once had a connection. So if it has no keys, they are lost
	Gone      bool             `json:"gone,omitempty"`   // it was taken out, and has to be taken away. Nothing runs any more
	Sums      map[string][]Sum `json:"sums"`             // of the files of each version
}

type Taken struct {
	Version string `json:"version"`
	Oldest  string `json:"oldest"`
}

// Trying is a new version that hasn't proven itself.
type Trying struct {
	Version   string        `json:"version"`
	Connected bool          `json:"connected"`
	Crashes   int           `json:"crashes"`
	Ran       time.Duration `json:"ran"` // since it has connected, or without a connection while the server works
	// Asking: the one before runs for a while, to see whether it connects. Network: it didn't either, so that is no
	// reason any more to go back.
	Asking  bool `json:"asking,omitempty"`
	Network bool `json:"network,omitempty"`
	// Repair: it has crashed too often, and there is no way back below the lowest version. So the one before runs for a while, only to
	// load a newer release (Run.OnlyRepair).
	Repair bool `json:"repair,omitempty"`
}

// Sum is a file of a version with its SHA-256.
type Sum struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// Install begins, or goes on after somebody with administrator rights has run an installer again: a newer version in it
// is tried like every other, and an older one changes nothing.
func (s *State) Install(version string, sums []Sum) {
	if s.Sums == nil {
		s.Sums = map[string][]Sum{}
	}
	before := s.Installed
	s.Installed, s.Sums[version] = version, sums
	switch {
	case s.Current == "":
		s.Current, s.Lowest = version, cmp.Or(s.Lowest, "0.0.0")
	case s.Current == before && relsig.Newer(version, s.newest()): // it lay where the new one lies now, so there is no way back
		s.Current, s.Previous, s.Trying = version, "", nil
	case relsig.Newer(version, s.newest()):
		s.Trying = &Trying{Version: version}
	}
}

// newest is the newest one that has got as far as running here.
func (s *State) newest() string {
	if s.Trying != nil {
		return s.Trying.Version
	}
	return s.Current
}

func (s *State) allowed(version string) bool {
	return version != "" && !relsig.Newer(s.Lowest, version)
}

// Takes says whether a release that the release key has signed (relsig.CheckAgent) may be installed here. damaged is a version
// whose files have to come once more, windows the version of Windows, and empty elsewhere.
func (s *State) Takes(r *relsig.AgentRelease, damaged, windows string, now time.Time) error {
	switch {
	case !s.allowed(r.Version):
		return ErrLowest
	case windows != "" && relsig.Newer(r.MinWindows, windows):
		return fmt.Errorf("%w: %s, and this is %s", ErrWindows, r.MinWindows, windows)
	case damaged != "" && r.Version == damaged:
		return nil
	case !relsig.Newer(r.Version, s.newest()):
		return ErrNotNewer
	case s.Bad != nil && s.Bad.Version == r.Version && now.Sub(time.Unix(int64(s.Bad.At), 0)).Abs() < again:
		return ErrBad
	}
	return nil
}

// Take notes a release whose files lie checked in their folder. sums are of these files. One that is there already was
// repaired. Otherwise it starts with Switch.
func (s *State) Take(r *relsig.AgentRelease, sums []Sum) {
	s.Sums[r.Version] = sums
	if r.Version != s.Current && r.Version != s.Previous && (s.Trying == nil || r.Version != s.Trying.Version) {
		s.Taken = &Taken{r.Version, r.Oldest}
	}
}

// Switch starts the version that was taken, if nothing newer has come meanwhile, for example with an installer. Then it is forgotten.
// From now on nothing below its oldest one runs, whatever comes. So if the present one is older than that, there is no way back.
func (s *State) Switch(version string) error {
	if s.Taken == nil || s.Taken.Version != version {
		return errors.New("update: this version wasn't taken")
	}
	if !s.allowed(version) || !relsig.Newer(version, s.newest()) {
		s.Taken = nil
		return ErrNotNewer
	}
	if relsig.Newer(s.Taken.Oldest, s.Lowest) {
		s.Lowest = s.Taken.Oldest
	}
	s.Trying, s.Taken = &Trying{Version: version}, nil
	return nil
}

// back is what remains of a new version that has failed.
func (s *State) back(why string, now time.Time) {
	s.Bad = &text.WentBack{Version: s.Trying.Version, Why: why, At: uint64(now.Unix())}
	s.Trying = nil
}

// Crashed is called when the agent has ended without being told to, or has said nothing for a minute. True: another version
// starts now, at once.
func (s *State) Crashed(now time.Time) bool {
	t := s.Trying
	switch {
	case t == nil || t.Asking:
		return false
	case t.Repair: // the one before. The new one gets another try
		t.Repair, t.Ran = false, 0
		return true
	}
	if t.Crashes++; t.Crashes < crashes {
		return false
	}
	s.back(WhyCrashed, now)
	if !s.allowed(s.Current) {
		s.Trying = &Trying{Version: t.Version, Repair: true}
	}
	return true
}

// Connected is called when the version that runs has a connection to the server.
func (s *State) Connected(now time.Time) {
	t := s.Trying
	s.Linked = true
	switch {
	case t == nil || t.Repair:
	case t.Asking: // the one before gets there, so the new one is the reason
		s.back(WhyNoLink, now)
	case !t.Connected:
		t.Connected, t.Ran = true, 0
	}
}

// Ran is called while the agent runs, with the time since the last call, by a clock that nobody can set. works: the server has
// said in a signed answer within the last minute that everything works there (text.AnswerStatus). True: another version starts now.
func (s *State) Ran(d time.Duration, works bool) bool {
	t := s.Trying
	switch {
	case t == nil:
		return false
	case t.Repair:
		if t.Ran += d; t.Ran >= oldLinks {
			t.Repair, t.Ran = false, 0
		}
		return !t.Repair
	case t.Connected:
		if t.Ran += d; t.Ran >= proven {
			s.Previous, s.Current, s.Trying = s.Current, t.Version, nil
		}
		return false
	case t.Network || !works || !t.Asking && !s.allowed(s.Current):
		return false
	}
	t.Ran += d
	switch {
	case t.Asking && t.Ran >= oldLinks:
		t.Asking, t.Network, t.Ran = false, true, 0
		return true
	case !t.Asking && t.Ran >= neverLinked:
		t.Asking, t.Ran = true, 0
		return true
	}
	return false
}

// Run is what the starter starts.
type Run struct {
	Version string
	Damaged string // the files of this version have to be loaded again
	// OnlyRepair: this one is older than the oldest that may run. It opens no connection to the relay and no session. It only
	// asks for an update.
	OnlyRepair bool
}

// Start chooses the version that runs now, for every case. whole says whether all files of a version are there and have their
// checksums.
func (s *State) Start(whole func(version string) bool) (r Run, err error) {
	want := s.newest()
	if s.Trying != nil && s.Trying.Asking {
		want = s.Current
	}
	order := []string{want, s.Current, s.Previous, s.Installed}
	if s.Trying != nil && s.Trying.Repair {
		for _, v := range order {
			if v != "" && v != want && whole(v) {
				return Run{Version: v, OnlyRepair: true}, nil
			}
		}
		s.Trying.Repair = false // there is none
	}
	for _, v := range order {
		if s.allowed(v) && whole(v) {
			if r.Version = v; v != want {
				r.Damaged = want
			}
			return r, nil
		}
	}
	for _, v := range order {
		if v != "" && whole(v) {
			return Run{v, want, true}, nil
		}
	}
	return r, errors.New("update: no version of the agent is undamaged. Run the installer again")
}

// Keeps are the versions whose folders stay. All others are deleted.
func (s *State) Keeps() (list []string) {
	list = append(list, s.Installed, s.Current, s.Previous)
	if s.Trying != nil {
		list = append(list, s.Trying.Version)
	}
	if s.Taken != nil {
		list = append(list, s.Taken.Version)
	}
	slices.Sort(list)
	return slices.DeleteFunc(slices.Compact(list), func(v string) bool { return v == "" })
}

// Due says whether a device changes to a new version now, if no session is open and it is connected. since is when it was
// first offered, now the device's own time of day.
func Due(o text.Offer, since, now time.Time) bool {
	h := o.Hours
	if o.Now || h == nil || h.From == h.To || now.Sub(since) > hoursAtMost {
		return true
	}
	hour := uint64(now.Hour())
	if h.From < h.To {
		return h.From <= hour && hour < h.To
	}
	return h.From <= hour || hour < h.To
}

// Late is what the app remembers of a device that doesn't have the newest version, so that a server that keeps updates
// back is noticed. Nothing in it hangs on the server, nor on the device's clock.
type Late struct {
	Since   int64  `json:"since"`   // when this app has first seen it, by its own clock
	Version string `json:"version"` // the newest one at that moment. Only this one or a newer one ends it
}

// Look takes the version that a device has signed last (text.RecordingSessions), and the newest release that this app has ever
// checked itself. True: everybody has to hear of it, because the device has been late for two weeks. Going from one old version to
// another changes nothing. Whether the device still signs lists is another question: if it doesn't, that is an alert of its own.
func (l Late) Look(version string, newest *relsig.AgentRelease, now time.Time) (next Late, held bool) {
	if l.Since > 0 && !relsig.Newer(l.Version, version) {
		l = Late{}
	}
	if l.Since == 0 && newest != nil && relsig.Newer(newest.Version, version) {
		l = Late{now.Unix(), newest.Version}
	}
	l.Since = min(l.Since, now.Unix()) // this clock was set back
	return l, l.Since > 0 && now.Sub(time.Unix(l.Since, 0)) >= lateFor
}

// NoNews: this app hasn't heard of any newer version for a long time. That is a line on the page and no alert, because
// often there is none.
func NoNews(newest *relsig.AgentRelease, now time.Time) bool {
	return newest != nil && now.Sub(newest.Date) > withoutNews
}
