package remote

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"proidentity/remote/papers"
	"proidentity/remote/scan"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// The scanners of the signed list, as they say themselves how they are. Our server only passes that on, and can leave it out: then they count as silent.

// Scanner is one that checks files for everybody.
type Scanner struct {
	Name       string `json:"name"`
	ID         string `json:"id"` // of the device, as the page calls it
	Connected  bool   `json:"connected"`
	Copies     int    `json:"copies"` // that it checks now, says the server
	Why        string `json:"why"`    // it doesn't work: one of package scan's words, or scannerSilent. "": it works
	Signatures int64  `json:"signatures"`
	Engine     string `json:"engine"` // version of ClamAV
	Newer      string `json:"newer"`  // there has been this one for a month
	Eset       string `json:"eset"`   // version of ESET, if that looks at each file, too

	hash text.Hash
	last text.ScanReport
}

const (
	scannerSilent = "silent"  // for a day nothing signed has come from it
	scannerNoEset = "no-eset" // it had ESET beside ClamAV, and says nothing of that any more
)

// scanners gives all of the list, also those about which the server says nothing.
func (s *Service) scanners(ctx context.Context, r *rights) ([]Scanner, error) {
	list := []Scanner{}
	if len(r.list.Scanners) == 0 {
		return list, nil
	}
	var got []papers.Scanner
	_, err := s.ask(ctx, "GET", "/v1/app/scanners", nil, &got)
	for _, a := range r.list.Scanners {
		h, e := text.Sum(a.KeyAgent)
		if e != nil {
			continue
		}
		x := Scanner{ID: keysName(h), Why: scannerSilent, hash: h}
		b, _ := text.Bytes(a.KeyAgent)
		if i := slices.IndexFunc(got, func(o papers.Scanner) bool { return slices.Equal(o.Keys, b) }); i >= 0 {
			x.Name, x.Connected, x.Copies = got[i].Device, got[i].Connected, got[i].Copies
			if got[i].Report != nil {
				x.reads(a, *got[i].Report)
			}
		}
		list = append(list, x)
	}
	return list, err
}

// reads takes a report that this scanner has signed itself, not longer than a day ago.
func (x *Scanner) reads(a text.AccessScanner, signed text.Signed) {
	t, err := sign.Open[text.ScanReport](a.Keys, signed)
	if err != nil || t.MainKey != a.MainKey || t.Scanner != x.hash {
		return
	}
	x.last, x.Signatures = t, int64(t.Signatures)
	x.Engine, x.Eset = scan.OfEngines(escaped(t.Engine))
	if t.Newer != nil {
		x.Newer = escaped(*t.Newer)
	}
	if age := clockNow().Unix() - int64(t.Made); age > int64(silentAfter/time.Second) || -age > int64(silentAfter/time.Second) {
		return
	}
	if x.Why = ""; !t.Works {
		if x.Why = scan.WhyError; t.Why != nil {
			x.Why = scan.Not(*t.Why).Known().Word
		}
	}
}

// Scanners is for the page of the devices, for those who manage access.
func (s *Service) Scanners() ([]Scanner, error) {
	r, list, err := s.devices(context.Background())
	if err != nil {
		return []Scanner{}, err
	}
	all, err := s.scanners(context.Background(), r)
	for i := range all { // the name from the list, not from the server
		all[i].Name = r.nameOf(all[i].hash, list)
	}
	return all, err
}

// scannerAlerts: threats that a scanner has signed, and scanners that don't work. missing gets those without a report. A day begins when
// this app has first noticed that, because it doesn't know since when somebody else has let one in. eset are those that have ever had one.
func (s *Service) scannerAlerts(ctx context.Context, r *rights, look *beside, missing map[string]int64, add func(Alert)) (eset map[string]bool) {
	eset = map[string]bool{}
	list, _ := s.scanners(ctx, r) // without an answer they are silent
	for _, x := range list {
		name := look.name(r.list, x.hash)
		if x.Eset != "" || r.known.Eset[x.ID] {
			if eset[x.ID] = true; x.Eset == "" && x.last.Number != 0 {
				add(Alert{ID: "scanner " + x.ID + "/" + scannerNoEset, At: int64(x.last.Made), Kind: papers.AlertScanner, Device: name, Of: scannerNoEset})
			}
		}
		for _, t := range x.last.Threats {
			add(Alert{ID: threatID(t.Session, t.Threat), At: int64(t.Time), Kind: papers.AlertThreat, Who: []string{t.Username}, Of: escaped(t.Threat)})
		}
		now := clockNow().Unix()
		switch day := now / int64(silentAfter/time.Second); {
		case x.Why == scannerSilent:
			at := int64(x.last.Made)
			if at == 0 {
				at = cmp.Or(r.known.NoList[x.ID], now)
				missing[x.ID] = at
			}
			if now-at > int64(silentAfter/time.Second) {
				add(Alert{ID: "scanner " + x.ID + fmt.Sprintf("/silent-%d", at), At: at, Kind: papers.AlertScanner, Device: name, Of: scannerSilent})
			}
		case x.Why != "":
			add(Alert{ID: "scanner " + x.ID + fmt.Sprintf("/%s-%d", x.Why, day), At: int64(x.last.Made), Kind: papers.AlertScanner, Device: name, Of: x.Why})
		case x.Newer != "":
			add(Alert{ID: "scanner " + x.ID + "/newer-" + x.Newer, At: int64(x.last.Made), Kind: papers.AlertScanner, Device: name, Of: "newer", Version: x.Newer})
		}
	}
	return eset
}

// threatID is the same from the scanner and from the device, so nobody reads of it twice.
func threatID(session text.ID, threat string) string {
	return "threat " + session.String() + "/" + escaped(strings.ToLower(threat))
}

// SetChecked switches the check of copied files on or off. Off takes as many people as a critical device.
func (s *Service) SetChecked(list uint64, on bool) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		if on && len(r.list.Scanners) == 0 {
			return problem(codeRequest, errors.New("there is no scanner"))
		}
		now := *r.list.Settings
		now.Checked = on
		c.Settings = &now
		return nil
	})
}

func (r *rights) scans(keys text.Hash) bool {
	_, ok := r.list.Scanner(keys)
	return ok
}
