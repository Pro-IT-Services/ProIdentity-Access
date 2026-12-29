package appside

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Newcomer is a computer that waits, as the two people see it who let it in. Everything but Address and Asked it has signed
// itself. Only the first person's app chooses, the second one's shows the same lines beside the change.
type Newcomer struct {
	Keys    text.KeyAgent
	Hash    text.Hash // keys hash
	Code    string    // its short code
	Name    string    // as the computer calls itself. Under this name it comes into the list
	User    string    // who is signed in there. Empty: nobody
	System  string    // for example windows-amd64
	Version string    // for example 10.0.26100
	Group   text.ID   // of its installer. Zero: it came with a line for one device
	Address string    // where the server says that it has asked from
	Near    bool      // it lies in a local network, or in one of the server's VPNs
	NoLocal bool      // papers.WaitingDevice.NoLocal
	Outside bool      // it came with an installer for computers outside, says the server
	Asked   int64
	// Installer and Proof are as in its question. Proven: this app has saved that installer, and the proof is right (papers.ProofOf).
	Installer text.ID
	Proof     *text.Hash
	Proven    bool
	Scanner   bool // it wants to check files for everybody. Never with others at once, whoever adds it compares its code
	// Apart is why it stands apart and isn't ticked. Empty: it fits.
	Apart string
}

const (
	ApartOne     = "one"     // it came with a line for one device. Whoever adds that one compares its code
	ApartGroup   = "group"   // the installer of another group, or of one that isn't in the list any more
	ApartName    = "name"    // the list has a device with this name already, or two of those that wait have it. Never at once
	ApartLost    = "lost"    // it was here before and has lost its keys. Whoever adds it says which entry it replaces
	ApartAddress = "address" // it asks from outside the local network and the VPN, although its installer wasn't made for that
	ApartOutside = "outside" // it came with an installer for computers outside. Always apart, and marked
	ApartScanner = "scanner" // it wants to check files for everybody
)

// Newcomers reads those that wait for this group, first those that fit. names are those of all devices in the list, as the
// app knows them from their entries. What isn't signed right is left out: a hacked server may have made it up.
func Newcomers(l access.List, group text.ID, waiting []papers.WaitingDevice, names []string) (list []Newcomer) {
	taken := map[string]int{}
	for _, n := range names {
		taken[strings.ToLower(n)]++
	}
	for _, w := range waiting {
		q, keys, err := papers.OpenJoin(l.MainKey, w.Question)
		if err != nil || text.CheckName(q.Computer) != nil || q.User != nil && text.CheckName(*q.User) != nil {
			continue
		}
		n := Newcomer{Keys: keys, Hash: q.Keys, Code: text.ShortCode(q.Keys), Name: q.Computer, System: q.System, Version: q.SystemVersion, Address: w.Address, Outside: w.Outside, Asked: w.Asked, Installer: q.Installer, Proof: q.Proof, Scanner: q.Scanner}
		at, err := netip.ParseAddr(w.Address)
		n.NoLocal = w.NoLocal
		n.Near = err == nil && (at.Unmap().IsPrivate() || w.VPN) // others in 100.64.0.0/10 may be customers of the same internet provider
		if q.User != nil {
			n.User = *q.User
		}
		if q.Group != nil {
			n.Group = *q.Group
		}
		if q.LostKeys {
			n.Apart = ApartLost
		}
		taken[strings.ToLower(n.Name)]++
		list = append(list, n)
	}
	there := slices.ContainsFunc(l.Groups, func(g text.AccessGroup) bool { return g.ID == group })
	for i := range list {
		n := &list[i]
		switch {
		case n.Group == text.ID{}:
			n.Apart = ApartOne
		case n.Group != group || !there:
			n.Apart = ApartGroup
		case n.Scanner:
			n.Apart = ApartScanner
		case n.Apart != "":
		case taken[strings.ToLower(n.Name)] > 1:
			n.Apart = ApartName
		case n.Outside:
			n.Apart = ApartOutside
		case !n.Near:
			n.Apart = ApartAddress
		}
	}
	slices.SortStableFunc(list, func(a, b Newcomer) int {
		return cmp.Or(cmp.Compare(a.Apart, b.Apart), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)))
	})
	return list
}

// LetIn puts those that somebody has ticked into a change c: one step for all of them, which counts with the second
// person's touch. entries go into papers.NewStep.Devices. Nobody has compared their codes, and the entries say so, or which installer has
// proven it.
func LetIn(c *text.ApprovalAccess, group text.ID, ticked []Newcomer) (entries []papers.Bytes, err error) {
	if len(ticked) == 0 || len(ticked) > papers.MostAtOnce {
		return nil, fmt.Errorf("appside: 1 to %d computers at once", papers.MostAtOnce)
	}
	for _, n := range ticked {
		if n.Apart != "" && n.Apart != ApartAddress && n.Apart != ApartOutside { // only these two are for a person to decide
			return nil, fmt.Errorf("appside: %q can only be added by itself", n.Name)
		}
		d := text.AccessDevice{KeyAgent: n.Keys, Name: n.Name, Group: group, Compared: n.Proven}
		if n.Proven {
			d.Installer = &n.Installer
		}
		h, err := access.HashOf(d)
		if err != nil {
			return nil, err
		}
		b, err := text.Bytes(d)
		if err != nil {
			return nil, err
		}
		c.Devices = append(c.Devices, h)
		entries = append(entries, b)
	}
	return entries, nil
}
