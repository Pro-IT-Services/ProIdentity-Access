// Package papers decides which papers of the main key count: the texts of the family
// "paper" in package text.
package papers

import (
	"errors"
	"fmt"
	"maps"
	"net/url"

	"proidentity/remote/link"
	"proidentity/remote/lock"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Known is what an agent, an app or Control knows of a main key.
type Known struct {
	MainKey text.Pair
	Newest  map[string]Number // by text.PaperKind
}

// Number is the number of the newest paper of its kind, and the main key that signed it.
type Number struct {
	MainKey text.Fingerprint
	Number  uint64
}

// ErrNotNewer means that the paper is genuine, but this one or a newer one is known.
var ErrNotNewer = errors.New("papers: not newer than the known one")

// Accept checks a paper and returns what is known afterwards. A successor names the new
// main key; from then on the old one counts for nothing. The caller stores the paper and
// the result together, so k itself doesn't change.
func (k Known) Accept(s text.Signed) (text.Paper, Known, error) {
	p, err := open(k.MainKey, s)
	if err != nil {
		return nil, k, err
	}
	known, err := text.FingerprintOf(k.MainKey)
	if err != nil {
		return nil, k, err
	}
	h, kind := p.Head(), text.PaperKind(p)
	if h.MainKey != known {
		return nil, k, errors.New("papers: names another main key")
	}
	// A new main key signs the current papers again with their numbers. So the same number
	// counts once more, but only from another main key than before.
	if old, ok := k.Newest[kind]; ok && (h.Number < old.Number || h.Number == old.Number && old.MainKey == known) {
		return nil, k, ErrNotNewer
	}
	if err := usable(p); err != nil {
		return nil, k, fmt.Errorf("papers: %s: %w", kind, err)
	}
	after := Known{k.MainKey, maps.Clone(k.Newest)}
	if after.Newest == nil {
		after.Newest = map[string]Number{}
	}
	after.Newest[kind] = Number{known, h.Number}
	if n, ok := p.(text.PaperSuccessor); ok {
		after.MainKey = n.Keys
	}
	return p, after, nil
}

// open leaves out PaperTest: it is checked once with sign.Open and thrown away.
func open(mainKey text.Pair, s text.Signed) (text.Paper, error) {
	switch text.LabelOf(s.Text) {
	case text.Label(text.PaperWorkingKeys{}):
		return sign.Open[text.PaperWorkingKeys](mainKey, s)
	case text.Label(text.PaperRecoveryKey{}):
		return sign.Open[text.PaperRecoveryKey](mainKey, s)
	case text.Label(text.PaperAddress{}):
		return sign.Open[text.PaperAddress](mainKey, s)
	case text.Label(text.PaperSuccessor{}):
		return sign.Open[text.PaperSuccessor](mainKey, s)
	}
	return nil, errors.New("papers: not a paper")
}

// usable refuses a paper whose keys or address can't be used. Taking it over would throw
// away the working one before it, for good. It doesn't look at the dates of the authorities
// (link.NewTrust).
func usable(p text.Paper) error {
	var keys []text.Pair
	switch p := p.(type) {
	case text.PaperWorkingKeys:
		if _, err := link.NewTrust(p.PQAuthority, p.ClassicAuthority); err != nil {
			return err
		}
		keys = []text.Pair{p.Tickets, p.Settings, p.Rights}
		if p.Scan != nil {
			keys = append(keys, *p.Scan)
		}
	case text.PaperRecoveryKey:
		if p.Method != lock.Method1 {
			return errors.New("unknown method")
		}
		_, err := lock.ParsePublic(p.Key)
		return err
	case text.PaperSuccessor:
		keys = []text.Pair{p.Keys}
	case text.PaperAddress:
		if u, err := url.Parse(p.Address); err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return errors.New("not an https address")
		}
	}
	for _, k := range keys {
		if _, _, err := sign.Parse(k); err != nil {
			return err
		}
	}
	return nil
}
