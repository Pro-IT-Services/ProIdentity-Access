package papers

import (
	"errors"

	"proidentity/remote/link"
	"proidentity/remote/text"
)

// Server is what an app or a device must know of a server before it believes it anything.
// The main key is pinned: it was compared, or came with a settings file. Everything else is
// proven by it.
type Server struct {
	MainKey text.Pair     `json:"main_key"`
	Papers  []text.Signed `json:"papers"` // in the order in which they were made
}

// Working are the present working keys of a server, checked.
type Working struct {
	MainKey text.Fingerprint
	List    text.PaperWorkingKeys
	Trust   link.Trust
}

func (s Server) Working() (w Working, err error) {
	known, found := Known{MainKey: s.MainKey}, false
	for _, signed := range s.Papers {
		var p text.Paper
		if p, known, err = known.Accept(signed); err != nil {
			return w, err
		}
		if list, ok := p.(text.PaperWorkingKeys); ok {
			w.List, found = list, true
		}
	}
	if !found {
		return w, errors.New("papers: no list of working keys")
	}
	if w.MainKey, err = text.FingerprintOf(known.MainKey); err != nil {
		return w, err
	}
	w.Trust, err = link.NewTrust(w.List.PQAuthority, w.List.ClassicAuthority)
	return w, err
}

// MainKeys are the present main key and all before it, back to the pinned one: the papers name each successor.
func (s Server) MainKeys() (list []text.Fingerprint, err error) {
	known := Known{MainKey: s.MainKey}
	add := func() error {
		f, err := text.FingerprintOf(known.MainKey)
		if err == nil && (len(list) == 0 || list[0] != f) {
			list = append([]text.Fingerprint{f}, list...)
		}
		return err
	}
	err = add()
	for _, signed := range s.Papers {
		if err == nil {
			_, known, err = known.Accept(signed)
		}
		if err == nil {
			err = add()
		}
	}
	return list, err
}
