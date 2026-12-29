package access

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"slices"

	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Target is a device on which no program of ours runs, as somebody has confirmed it.
type Target struct {
	text.AccessTarget
	Stands text.AccessDeviceHash // what the list holds of it
	Found  *text.Found           // nil: nobody has looked there yet, so nothing can be opened
	seen   text.Signed           // text.LinkSeen, from which Found was taken. Only SeenBy checks it
}

var (
	ErrTarget = errors.New("access: this isn't the device behind this one that was approved, or it has changed since")
	// ErrNothing: nothing that could be opened was found, or the person doesn't want what was found.
	ErrNothing = errors.New("access: nothing of this device can be opened")
)

// Target reads what somebody has confirmed about a device without a program of ours, and what was found
// there. Both may come from the server, only the list counts. found is a text.AccessFound.
func (l List) Target(entry []byte, found *text.Signed) (t Target, err error) {
	if t.AccessTarget, err = text.Read[text.AccessTarget](entry); err != nil {
		return t, err
	}
	if t.Stands, err = TargetHash(t.AccessTarget); err != nil {
		return t, err
	}
	if t.MainKey != l.MainKey || !slices.Contains(l.Devices, t.Stands) {
		return t, errors.New("access: nobody has confirmed this device, or only with another name, group or address")
	}
	if found != nil {
		f, err := sign.Open[text.AccessFound](t.Finder, *found)
		if err == nil {
			err = t.CheckFound(f.Found)
		}
		if err != nil {
			return t, err
		}
		t.Found, t.seen = &f.Found, f.Seen
	}
	return t, nil
}

// Saw reads what the device in between, with these keys, says it has found there (text.LinkSeen).
func (t Target) Saw(through text.KeyAgent, signed text.Signed) (f text.Found, err error) {
	seen, err := sign.Open[text.LinkSeen](through.Keys, signed)
	if err != nil {
		return f, err
	}
	keys, err := text.Sum(through)
	if err != nil {
		return f, err
	}
	if seen.MainKey != t.MainKey || seen.Agent != keys || keys != t.Through {
		return f, errors.New("access: another device has looked than the one that shall reach it")
	}
	return seen.Found, t.CheckFound(seen.Found)
}

// SeenBy says whether the device in between, with these keys, has itself found what counts as found here. The
// app may have left something out, but not changed anything: it may be hacked.
func (t Target) SeenBy(through text.KeyAgent) error {
	if t.Found == nil {
		return nil
	}
	seen, err := t.Saw(through, t.seen)
	if err != nil {
		return err
	}
	other := func(w text.FoundWeb) bool {
		return !slices.ContainsFunc(seen.Web, func(s text.FoundWeb) bool { return reflect.DeepEqual(w, s) })
	}
	if t.Found.Address != seen.Address || slices.ContainsFunc(t.Found.Web, other) || t.Found.SSH != nil && !reflect.DeepEqual(t.Found.SSH, seen.SSH) ||
		t.Found.RDP != nil && !reflect.DeepEqual(t.Found.RDP, seen.RDP) || t.Found.VNC && !seen.VNC {
		return errors.New("access: this isn't what the device in between has found there")
	}
	return nil
}

// TargetHash is what the list holds of a device without a program of ours. It refuses what nobody could
// use, or what people could misread.
func TargetHash(t text.AccessTarget) (h text.AccessDeviceHash, err error) {
	var e1, e2 error
	h.Keys, e1 = text.Sum(text.KeyTarget{MainKey: t.MainKey, ID: t.ID})
	h.Entry, e2 = text.Sum(t)
	if err := errors.Join(e1, e2, text.CheckName(t.Name), CheckAddress(t.Address)); err != nil {
		return h, err
	}
	ports := slices.Clone(t.Web)
	for _, p := range []uint64{t.SSH, t.RDP, t.VNC} {
		if p != 0 {
			ports = append(ports, p)
		}
	}
	if len(ports) == 0 || len(ports) > maxPorts || slices.ContainsFunc(ports, func(p uint64) bool { return p == 0 || p > 65535 }) {
		return h, errors.New("access: a device needs a web page, SSH, RDP or VNC, on real ports")
	}
	if slices.Sort(ports); len(slices.Compact(slices.Clone(ports))) != len(ports) {
		return h, errors.New("access: the same port twice")
	}
	return h, nil
}

const maxPorts = 8

var hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// CheckAddress accepts an IP address or the name of a computer in small letters, and nothing beside it: no
// port, no path, no zone.
func CheckAddress(s string) error {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" || a.Is4In6() || a.String() != s {
			return fmt.Errorf("access: %q isn't the usual form of this address", s)
		}
		return nil
	}
	if len(s) > 80 || !hostName.MatchString(s) {
		return fmt.Errorf("access: %q is neither an IP address nor a name", s)
	}
	return nil
}

// CheckFound says whether something belongs to this entry: found there, at an IP address, and only on the
// ports of the entry.
func (t Target) CheckFound(f text.Found) error {
	a, err := netip.ParseAddr(f.Address)
	if err != nil {
		return err
	}
	if err := CheckAddress(f.Address); err != nil {
		return err
	}
	if typed, err := netip.ParseAddr(t.Address); err == nil && typed != a {
		return fmt.Errorf("access: found at %v, but the person has typed %v", a, typed)
	}
	if f.Entry != t.Stands.Entry || f.SSH != nil && t.SSH == 0 || f.RDP != nil && t.RDP == 0 || f.VNC && t.VNC == 0 {
		return ErrTarget
	}
	ports := slices.Clone(t.Web)
	for _, w := range f.Web {
		i := slices.Index(ports, w.Port)
		if i < 0 || w.Certificate == nil && w.Old {
			return ErrTarget
		}
		ports = slices.Delete(ports, i, i+1)
	}
	if len(f.Web) == 0 && f.SSH == nil && f.RDP == nil && !f.VNC {
		return ErrNothing
	}
	return nil
}

// Unmarked finds the strictest of all entries that lead to the same device as t, if more others have to agree there than t
// says: reached through the same one, and the same by its address or host key (SameAs). Then t opens
// nothing. Through another one the same address can be another device, in another network.
func (l List) Unmarked(t Target, all []Target) (o *Target) {
	most := l.Others(t.Stands.Keys)
	for i, x := range all {
		if n := l.Others(x.Stands.Keys); n > most && x.Through == t.Through && x.SameAs(t) {
			o, most = &all[i], n
		}
	}
	return o
}

// SameAs says whether two are the same device: they lead to the same address, as somebody has typed it or as it was found,
// or the same SSH host key was found at both. Almost every server and switch has a second address.
func (t Target) SameAs(o Target) bool {
	if a, b := t.Found, o.Found; a != nil && b != nil && a.SSH != nil && b.SSH != nil && len(a.SSH.HostKey) > 0 && bytes.Equal(a.SSH.HostKey, b.SSH.HostKey) {
		return true
	}
	at := func(t Target) []string {
		if t.Found == nil {
			return []string{t.Address}
		}
		return []string{t.Address, t.Found.Address}
	}
	return overlap(at(t), at(o))
}

// Like says whether both show the same certificate or SSH host key. They could be the same device, but some makers give all devices
// of a model the same certificate, so the app only warns.
func (t Target) Like(o Target) bool {
	of := func(t Target) (list []text.Hash) {
		if t.Found == nil {
			return nil
		}
		for _, w := range t.Found.Web {
			if w.Certificate != nil {
				list = append(list, *w.Certificate)
			}
		}
		if t.Found.RDP != nil {
			list = append(list, t.Found.RDP.Certificate)
		}
		if t.Found.SSH != nil && len(t.Found.SSH.HostKey) > 0 {
			list = append(list, sha256.Sum256(t.Found.SSH.HostKey))
		}
		return list
	}
	return slices.ContainsFunc(of(t), func(h text.Hash) bool { return slices.Contains(of(o), h) })
}

// Mark makes it a critical device: so many others have to agree.
func (t Target) Mark(others uint64) text.AccessCritical {
	return text.AccessCritical{Device: t.Stands.Keys, Through: t.Through, Others: others}
}

// Known says whether anybody can tell at which address it is.
func (t Target) Known() bool {
	_, err := netip.ParseAddr(t.Address)
	return t.Found != nil || err == nil
}

// Hidden is how many others have to agree for the strictest critical device that this one reaches and that isn't among all of
// them, or of which nobody has seen yet where it is. Every other one could be the same, so with fewer others it opens nothing.
func (l List) Hidden(through text.Hash, all []Target) (others int) {
	for _, d := range l.Critical {
		if d.Through == through && d.Device != through && !slices.ContainsFunc(all, func(t Target) bool { return t.Stands.Keys == d.Device && t.Known() }) {
			others = max(others, int(d.Others))
		}
	}
	return others
}

// Named is the device in approvals and tickets.
func (t Target) Named() *text.Target { return &text.Target{Entry: t.Stands.Entry, Name: t.Name} }

// Ports are those that a session of this kind may reach there: only where the right thing was found. Every
// kind that isn't here has none.
func (t Target) Ports(kind string) (list []uint64) {
	switch f := t.Found; {
	case f == nil:
	case kind == text.SessionWeb:
		for _, w := range f.Web {
			list = append(list, w.Port)
		}
	case kind == text.SessionTerminal && f.SSH != nil:
		return []uint64{t.SSH}
	case kind == text.SessionDesktop && f.RDP != nil:
		return []uint64{t.RDP}
	case kind == text.SessionVNC && f.VNC:
		return []uint64{t.VNC}
	}
	return list
}

// Has says whether a session of this kind can be opened with it.
func (t Target) Has(kind string) bool {
	return t.Found != nil && kind == text.SessionWatch || len(t.Ports(kind)) > 0
}

// approved says whether a connection is with exactly this device, reached through the one with these keys. One
// without a Target is only with the device itself.
func (t *Target) approved(l List, through text.Hash, v text.ApprovalConnection) bool {
	if t == nil || v.Target == nil {
		return t == nil && v.Target == nil
	}
	return *v.Target == *t.Named() && t.Through == through && slices.Contains(l.Devices, t.Stands) && t.Has(v.Kind)
}
