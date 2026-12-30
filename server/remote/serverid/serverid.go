// Package serverid says whether a server has a permit, and to which addresses an installer or agent may go (MayGo). The permit is a file that
// the makers of ProIdentity Access have signed for one installation, and at most one domain (Keys). Nobody has to ask anybody for it, so it
// works without internet.
//
// Every agent and app decides for itself. A server can bring its permit along, but nothing it says about itself counts.
package serverid

import (
	"crypto/mldsa"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"proidentity/remote/relsig"
	"proidentity/remote/sign"
	"proidentity/remote/text"
	"proidentity/remote/webauthn"
)

const (
	day   = 24 * 60 * 60
	grace = 30 * day

	// FreeKind is the only kind of permit so far.
	FreeKind = "free"
	// PermitLife is the longest time a permit may count: three years, for companies whose computers have no internet. Usually it is one.
	PermitLife = (3*365 + 1) * day
)

// Reason says why something isn't possible. Its word is fixed. The app shows a text of its own language for it, logs and "status" the one here.
type Reason string

const (
	NoPermit    Reason = "no-permit"
	BadPermit   Reason = "bad-permit"
	Withdrawn   Reason = "withdrawn"
	NotYet      Reason = "not-yet"
	Ended       Reason = "ended"
	OtherServer Reason = "other-server"
	OldKeys     Reason = "old-keys"
	Older       Reason = "older"
	BadAddress  Reason = "bad-address"
	NeedsPermit Reason = "needs-permit"
	OtherDomain Reason = "other-domain"
)

// Reasons are all of them with their text for logs.
var Reasons = map[Reason]string{
	NoPermit:    "the server has no permit",
	BadPermit:   "the permit wasn't made by the makers of ProIdentity Access, or this version can't read it",
	Withdrawn:   "the permit was withdrawn",
	NotYet:      "the permit doesn't count yet",
	Ended:       "the permit has ended",
	OtherServer: "the permit belongs to another installation. A new installation needs a new permit",
	OldKeys:     "the permit is for other working keys of this server",
	Older:       "there is a newer permit for this server already",
	BadAddress:  "this isn't a usual name or IP address",
	NeedsPermit: "for a domain the server needs a free permit. Without one there is only its IP address",
	OtherDomain: "the server's permit is for another domain",
}

func (r Reason) Error() string { return Reasons[r] }

// Server is what a device or app knows of a server and has checked before.
type Server struct {
	// MainKeys has the main key it trusts, then those before it whose successor papers it has
	// checked itself. So a new main key doesn't cut off the devices until there is a new
	// permit. A new installation knows only the present one.
	MainKeys []text.Fingerprint
	List     uint64       // number of the newest list of working keys
	Permit   *text.Signed // if it has one
}

// Judge gives the permit that counts now for this server, also in the 30 days after its end. Then the server is verified. Otherwise the error
// is a Reason. by is always PermitKey, except in tests.
func Judge(by Keys, s Server, now time.Time) (*text.PermitServer, error) {
	p, err := Lasting(by, s)
	switch now := uint64(now.Unix()); {
	case err != nil:
		return nil, err
	case now < p.From:
		return nil, NotYet
	case now >= p.Until+grace:
		return nil, Ended
	}
	return p, nil
}

// Lasting is Judge without the time. A computer that belongs to a server stays with it under its domain, also when somebody has forgotten the
// end of the permit. It only warns again then.
func Lasting(by Keys, s Server) (*text.PermitServer, error) {
	if s.Permit == nil {
		return nil, NoPermit
	}
	p, err := readPermit(by, *s.Permit)
	switch {
	case err != nil:
		return nil, BadPermit
	case !slices.Contains(s.MainKeys, p.MainKey):
		return nil, OtherServer
	case s.List < p.List:
		return nil, OldKeys
	case slices.Contains(withdrawn(), p.Number):
		return nil, Withdrawn
	}
	return &p, nil
}

// Newer gives the permit that is kept, of the one that is there and one that has come: for this server the one with the higher number. So an
// older one never comes back, whoever shows it.
func Newer(by Keys, mainKeys []text.Fingerprint, have, come *text.Signed) *text.Signed {
	number := func(s *text.Signed) uint64 {
		if s != nil {
			if p, err := readPermit(by, *s); err == nil && slices.Contains(mainKeys, p.MainKey) {
				return p.Number
			}
		}
		return 0
	}
	if number(come) > number(have) {
		return come
	}
	return have
}

// readPermit checks what never changes about a permit.
func readPermit(by Keys, s text.Signed) (text.PermitServer, error) {
	p, err := by.Open(s)
	if err != nil {
		return p, err
	}
	// A kind that this version doesn't know may have rules that it doesn't know either.
	if p.Kind != FreeKind {
		return p, errors.New("serverid: a permit of an unknown kind")
	}
	if p.Until <= p.From || p.Until-p.From > PermitLife {
		return p, errors.New("serverid: a permit counts for three years at most")
	}
	if p.Domain != nil {
		if name, err := Name(*p.Domain); err != nil || name != *p.Domain {
			return p, errors.New("serverid: the permit names something that isn't a domain")
		}
	}
	return p, text.CheckName(p.Organisation)
}

// Fits is asked before a new permit is kept: by the owner's command, by the app before it uploads the file, with the
// main key that it remembers itself, and once more by Control. Whether a permit counts is decided by Judge alone, at every agent and app.
func Fits(by Keys, s text.Signed, mainKey text.Fingerprint, list uint64, now time.Time) (text.PermitServer, error) {
	p, err := readPermit(by, s)
	switch now := uint64(now.Unix()); {
	case err != nil:
		return p, BadPermit
	case p.MainKey != mainKey:
		return p, OtherServer
	case p.List != list:
		return p, OldKeys
	case slices.Contains(withdrawn(), p.Number):
		return p, Withdrawn
	case now < p.From:
		return p, NotYet
	case now >= p.Until:
		return p, Ended
	}
	return p, nil
}

// AlertDue tells Control whether all admins have to hear that a permit ends: 30 days before,
// at the end, and every week of the 30 days of grace. last is when they were told before
// about this permit, or 0.
func AlertDue(until, last, now uint64) bool {
	for _, days := range []int{-30, 0, 7, 14, 21, 28} {
		if at := until + uint64(days*day); last < at && at <= now {
			return true
		}
	}
	return false
}

// Keys say who may sign permits.
type Keys struct {
	Release relsig.Public // the release key, both halves. It signs permits under a label of their own
	Own     []PageKey     // security keys of the owner that sign only permits, at most MaxOwn
}

// MaxOwn: two on the owner's page for permits, and two more while he changes them.
const MaxOwn = 4

// PageKey is a security key with which the owner gives permits on his page (scripts/permitweb), together with the half that the machine with this
// page has. A permit needs both.
type PageKey struct {
	Page string    `json:"page"` // https://permits.example.com. The security key signs for no other one
	Keys text.Pair `json:"keys"` // PQ: the machine's half. Classic: the security key
}

// ID is the short code of it, which the page shows, too.
func (k PageKey) ID() string {
	h := sha256.Sum256(slices.Concat([]byte("proidentity-permit-page-key-v1\n"+k.Page+"\n"), k.Keys.PQ[:], k.Keys.Classic[:]))
	return text.ShortCode(h)
}

// check says whether this could ever give a permit. Without https anybody on the way could show another page, and "localhost" is the name of every
// program on a computer. So a page that somebody only tries out signs nothing that counts.
func (k PageKey) check() error {
	name, e1 := webauthn.Name(k.Page)
	domain, e2 := Name(name)
	_, _, e3 := sign.Parse(k.Keys)
	if e1 != nil || e2 != nil || domain != name || !strings.HasPrefix(k.Page, "https://") {
		return errors.New("serverid: this page can't give permits")
	}
	return e3
}

// open checks both signatures under a permit. The classic one is that of a security key, over exactly this text: its challenge is the text's SHA-256.
func (k PageKey) open(s text.Signed) error {
	if err := k.check(); err != nil {
		return err
	}
	pq, _, err := sign.Parse(k.Keys)
	if err != nil {
		return err
	}
	if err := mldsa.Verify(pq, s.Text, s.PQ[:], &mldsa.Options{}); err != nil {
		return fmt.Errorf("serverid: %w", err)
	}
	classic, err := webauthn.Read(s.Classic)
	if err != nil {
		return err
	}
	challenge := sha256.Sum256(s.Text)
	return webauthn.Check(k.Page, k.Keys.Classic, challenge[:], classic)
}

// FromPage is the file permit-key.json as the owner's page writes it. A new one simply takes the place of the old one: it always has everything.
type FromPage struct {
	Keys      []PageKey `json:"keys"`
	Withdrawn []uint64  `json:"withdrawn"` // permits that were taken back there
	Earlier   []string  `json:"earlier"`   // SHA-256 of the permits whose security key counts no more, but they do
}

// Known says whether this program has all of it inside already.
func (f FromPage) Known() bool {
	have := Builtin()
	return !slices.ContainsFunc(f.Keys, func(k PageKey) bool { return !slices.Contains(have.Keys, k) }) &&
		!slices.ContainsFunc(f.Withdrawn, func(n uint64) bool { return !slices.Contains(have.Withdrawn, n) }) &&
		!slices.ContainsFunc(f.Earlier, func(s string) bool { return !slices.Contains(have.Earlier, s) }) && len(f.Keys) == len(have.Keys)
}

// Builtin is the file that this program has inside. The page takes over from it what an older backup of its machine has forgotten.
func Builtin() (f FromPage) {
	if json.Unmarshal(permitKey, &f) != nil || len(f.Keys) > MaxOwn { // a test reads it, too
		return FromPage{}
	}
	return f
}

// PermitKey are the keys that this program has inside. A list of release keys that comes with a release (relsig.Keys.Take) changes nothing here:
// it comes from the very server that would show a false permit, so that one could hold it back anyway.
func PermitKey() Keys { return Keys{Release: relsig.Builtin().Release, Own: Builtin().Keys} }

// Open reads a permit that one of these keys has signed. Its label is looked at first: what the release key has signed as a release, an agent
// or anything else is no permit, whatever its signatures say.
func (k Keys) Open(s text.Signed) (text.PermitServer, error) {
	p, err := text.Read[text.PermitServer](s.Text)
	if err != nil {
		return p, err
	}
	sum := sha256.Sum256(s.Text)
	if slices.Contains(earlier(), hex.EncodeToString(sum[:])) {
		return p, nil
	}
	for _, own := range k.Own {
		if own.open(s) == nil {
			return p, nil
		}
	}
	if err := k.Release.Verify(s.Text, s.Classic, s.PQ[:]); err != nil {
		return text.PermitServer{}, err
	}
	return p, nil
}

// The permits that were out when the owner got a new release key: SHA-256 of their texts, as "relsign new-release-key" writes them here. The
// program names them itself, so they need no signature any more. Whatever else an earlier key has signed, or a thief with it, doesn't count.
//
//go:embed earlier.json
var earlierFile []byte

func earlier() (sums []string) {
	json.Unmarshal(earlierFile, &sums) // a test reads it, too
	return append(sums, Builtin().Earlier...)
}

// The numbers of the permits that were taken back, as "relsign permit withdraw" writes them here. They count from the next version of agent, app and
// server on.
//
//go:embed withdrawn.json
var withdrawnFile []byte

func withdrawn() (numbers []uint64) {
	json.Unmarshal(withdrawnFile, &numbers) // a test reads it, too
	return append(numbers, Builtin().Withdrawn...)
}
