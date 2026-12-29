package access

import (
	"errors"
	"slices"
	"time"

	"proidentity/remote/papers"
	"proidentity/remote/scan"
	"proidentity/remote/text"
)

// Scanners: devices that check files for everybody (package scan).

var ErrNoScanner = errors.New("access: this device isn't a scanner, or the session has no files")

// scannerKeys is the keys hash of a scanner, as in AccessDeviceHash. Keys that can't be written down belong to no device.
func scannerKeys(s text.AccessScanner) text.Hash {
	sum, err := text.Sum(s.KeyAgent)
	if err != nil {
		return text.Hash{}
	}
	return sum
}

func (l List) scanner(keys text.Hash) (text.AccessScanner, bool) {
	if i := slices.IndexFunc(l.Scanners, func(s text.AccessScanner) bool { return scannerKeys(s) == keys }); i >= 0 {
		return l.Scanners[i], true
	}
	return text.AccessScanner{}, false
}

func (l List) scans(keys text.Hash) bool { _, ok := l.scanner(keys); return ok }

// Scanner gives the keys with which this scanner signs its results, for scan.Copy. Only those that two people have let in count.
func (l List) Scanner(keys text.Hash) (text.Pair, bool) {
	s, ok := l.scanner(keys)
	return s.Keys, ok
}

// AddScanner turns a change that lets a device in into one that makes it a scanner. From the first one on files are checked everywhere. entry
// is the one that stands in the change, too.
func (l List) AddScanner(c text.ApprovalAccess, entry text.AccessDevice) text.ApprovalAccess {
	c.Scanners = append(slices.Clip(c.Scanners), text.AccessScanner{KeyAgent: entry.KeyAgent})
	if !l.Settings.Checked {
		s := *l.Settings
		if c.Settings != nil {
			s = *c.Settings
		}
		s.Checked = true
		c.Settings = &s
	}
	return c
}

// Files says what counts for copies with this device. App and device ask it themselves, so our server can't switch the check off.
func (l List) Files(at Place) scan.Rule {
	switch {
	case !l.Settings.Checked && !l.noFiles(at):
		return scan.Free
	case l.unscanned(at.Group):
		return scan.Noted
	}
	return scan.Only
}

// noFiles: a critical device has none as long as nothing checks them, unless its group allows that.
func (l List) noFiles(at Place) bool {
	return l.Others(at.Keys) > 0 && !l.Settings.Checked && !l.unscanned(at.Group)
}

// copying are the rights with which files come and go. From a web page somebody saves them, and gives them to it, without a right of its own.
var copying = []string{text.AbilityCopyTo, text.AbilityCopyFrom, text.SessionWeb}

// copies says whether this person may copy files with any device at all. A scanner knows no more: it doesn't see the devices of others.
func (l List) copies(person string) bool {
	return slices.ContainsFunc(l.Groups, func(g text.AccessGroup) bool {
		return slices.ContainsFunc(copying, func(kind string) bool { return l.May(person, g.ID, kind) })
	}) || slices.ContainsFunc(l.Limited, func(x text.AccessLimited) bool {
		return x.Person == person && l.clock() < x.Until && slices.ContainsFunc(copying, func(kind string) bool { return slices.Contains(x.Kinds, kind) })
	})
}

// Scan is one copy that a scanner may check.
type Scan struct {
	Ticket papers.Ticket // for way.ToApp
	Left   time.Duration
}

// OpenScan decides about a ticket for a scanner. Nobody has touched a key for it: the person of the session has approved the copying, and a
// scanner has nothing that anybody could take away. So it asks only whether this person may copy at all.
func (d Door) OpenScan(values *Values, session text.ID, signed text.Signed) (s Scan, err error) {
	value, age, err := values.Take(session)
	if err != nil {
		return s, err
	}
	keys, err := text.Sum(d.Device.KeyAgent)
	if err != nil {
		return s, err
	}
	t, err := papers.OpenTicket(d.Working, signed)
	if err != nil {
		return s, err
	}
	if err = t.ForAgent(d.Self, keys, d.Device.Name, value); err != nil {
		return s, err
	}
	p, ok := d.List.Person(t.Person)
	switch {
	case t.Session != session:
		return s, ErrValue
	case t.Kind != text.SessionScan || !d.List.scans(keys):
		return s, ErrNoScanner
	case !ok || p.Username != t.Username:
		return s, ErrPerson
	case !d.List.copies(p.ID):
		return s, ErrNoRight
	}
	if err := times(t.Asked, t.Until); err != nil {
		return s, err
	}
	if s = (Scan{t, time.Duration(t.Until-t.Asked)*time.Second - age}); s.Left <= 0 {
		return Scan{}, ErrLate
	}
	return s, nil
}
