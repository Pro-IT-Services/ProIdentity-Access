// Package remotehook is all that the VPN server calls of a part that normal builds don't
// have. There Off stands in its place.
package remotehook

import (
	"net/http"
	"net/netip"

	"github.com/go-chi/chi/v5"

	"proidentity/internal/wireguard"
)

// Hook has what the server calls so far. Whoever needs a further place adds it here,
// together with the call.
type Hook interface {
	// Start is the last step of the server's start, when the VPN runs. It returns at once,
	// and it can't fail: the VPN comes first.
	Start(vpn VPN, tell Tell, codes Codes)
	// Routes adds its calls below /api/v1. open is for everybody. signedIn is behind the
	// sign-in, and there who says who asks.
	Routes(open, signedIn chi.Router, who func(*http.Request) Caller)
}

// VPN is what this part may ask the VPN server, and the one thing that it tells it.
type VPN interface {
	All() []*wireguard.ServerInstance
	// Open says who in the VPN reaches the private port without a resource for it. It counts until the next call. The VPN never
	// asks back, so nothing that goes wrong in this part holds up a connection. An error means that not every session has it yet:
	// whoever calls has to try it again.
	Open(Opening) error
}

// Opening is the private port for the VPN: TCP to exactly these addresses of this server, for full admins, these people and these
// sessions. Everybody else needs a resource for it, as for any other port.
type Opening struct {
	At       []netip.AddrPort // none: it is closed for all
	People   []string         // user IDs
	Sessions []string         // VPN sessions of computers that people reach through remote management, whoever works there
}

// Tell sends a message to these people (user IDs) and to those who are chosen for alerts, also while alerts are
// switched off. Nobody can answer it.
type Tell func(title string, lines, people []string) error

// Codes is all that this part gets to know about the second factor with which people sign in.
type Codes interface {
	// Which names the one that somebody has now: another name after a new phone or a reset, "" if there is none.
	Which(person string) (string, error)
	// Check looks at a 6-digit code, which counts only once. An error means that nobody knows whether it is right.
	Check(person, which, code string) (Verdict, error)
	// Reset takes the second factor away, as a full admin does in the panel. It is for root.
	Reset(person string) error
}

type Verdict int

const (
	CodeWrong Verdict = iota
	CodeRight
	CodeUsed  // it is right, but was used already, or perhaps before this server has started
	CodeOther // this person has another second factor by now
	CodeBusy  // too many checks in this minute
)

// Caller is somebody who is signed in.
type Caller struct {
	Person       string // user ID
	Username     string
	Admin        bool // full admin
	TokenVersion int
	Session      string // as it will stand in revoked_tokens once the sign-in has ended
	Until        int64  // when the sign-in runs out, if it isn't renewed
	// SignedInOn is the registered app that got this sign-in. That this request comes from it is
	// proven only if Installation says so, too.
	SignedInOn string
	// Installation is the registered app that has encrypted the body of this request, "" if
	// none did.
	Installation string
}

type Off struct{}

func (Off) Start(VPN, Tell, Codes) {}

func (Off) Routes(chi.Router, chi.Router, func(*http.Request) Caller) {}
