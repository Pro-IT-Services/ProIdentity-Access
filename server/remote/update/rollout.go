package update

import (
	"slices"
	"time"

	"proidentity/remote/relsig"
	"proidentity/remote/text"
)

// Rollout is how the server gives out one version: first to a few, a day later to all. It keeps devices from a version that
// fails, and nothing more. A hacked server may do it in another way, so no device relies on it.
type Rollout struct {
	Version string `json:"version"`
	State   string `json:"state"`
	Why     string `json:"why,omitempty"` // with Stopped: the name of the device that went back
	Now     bool   `json:"now,omitempty"` // somebody has said: to all, at once
}

const (
	Testing = "testing" // a few have it
	Stopped = "stopped" // one of them went back. It goes on only when a person says so
	Wide    = "wide"    // all get it
)

// Device is what the server knows of one from its questions (text.QuestionUpdate).
type Device struct {
	Name      string
	Test      bool // its group tries new versions first
	Version   string
	Lowest    string
	Since     time.Time // that it runs this version
	Connected bool
	Offered   bool // the version of the rollout, at any time before
	Back      *text.WentBack
}

func (d Device) has(version string) bool { return d.Version == version }

// GoOn is a person's word: to all from now on. now is also: without waiting for the hours of their groups.
func (r *Rollout) GoOn(now bool) { r.State, r.Why, r.Now = Wide, "", r.Now || now }

// Look brings the state up to date. True: it is stopped since this moment, and everybody has to hear of it.
func (r *Rollout) Look(devices []Device, now time.Time) (stopped bool) {
	if r.State == Wide || r.State == Stopped {
		return false
	}
	r.State = Testing
	have, connected, first := 0, 0, now
	for _, d := range devices {
		if d.Back != nil && d.Back.Version == r.Version {
			r.State, r.Why = Stopped, d.Name
			return true
		}
		if d.has(r.Version) {
			if have++; d.Connected {
				connected++
			}
			if d.Since.Before(first) {
				first = d.Since
			}
		}
	}
	if have > 0 && 2*connected >= have && now.Sub(first) >= testDuration {
		r.State = Wide
	}
	return false
}

// Offers says whether a device that asks now gets the version. devices are all, with this one.
func (r *Rollout) Offers(d Device, devices []Device) bool {
	switch {
	case !relsig.Newer(r.Version, d.Version):
		return false
	case r.State == Wide || d.Offered || relsig.Newer(d.Lowest, d.Version): // the last one can do nothing else
		return true
	case r.State == Stopped:
		return false
	case slices.ContainsFunc(devices, func(o Device) bool { return o.Test }):
		return d.Test
	}
	tries := 0
	for _, o := range devices {
		if o.Offered || o.has(r.Version) {
			tries++
		}
	}
	return tries < (len(devices)+testDevices-1)/testDevices
}
