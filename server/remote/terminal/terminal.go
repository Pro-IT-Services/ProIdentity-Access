// Package terminal is the language between app and agent for a terminal on a device, and the
// app's side of it. The agent's side is in agent/shell: it is the SSH client of the device's
// own SSH server, and the app has the login.
//
// The app never speaks SSH with the agent. So there is no message with which it could ask
// for a forwarding, a further channel or a file, and an unknown message ends the connection.
//
//	app    -> agent   Start         who logs in, size of the window
//	agent  -> app     LoginWanted   the key exchange with the SSH server, with proof
//	app    -> agent   Login         signature or password, only after the app's checks
//	agent  -> app     Ready         logged in, the shell runs
//	app    -> agent   Input, Size   as often as needed
//	agent  -> app     Output        as often as needed
//	agent  -> app     Watched       who watches now, whenever that changes
//	either -> other   End           nothing comes after it
//
// Somebody who watches gets only Output, Size and End from the agent, and may send only End.
//
// The types stand in package link. Bodies are the fields below as SSH writes them (RFC 4251,
// section 5). Login, Input and Output have only bytes, Watched has one name in each line, Ready
// has nothing.
package terminal

import (
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/link"
	"proidentity/remote/terminal/kexdata"
)

const (
	MaxUser = 255
	// MaxInput is the largest message with keys. Input cuts longer ones, for example a long
	// text that somebody pastes.
	MaxInput = 32 << 10
	MaxSize  = 1000 // columns and rows
)

type Start struct {
	User       string
	PublicKey  []byte // empty: the login is a password
	Cookie     []byte // 16 random bytes that must stand in the agent's offer to the SSH server
	Term       string
	Cols, Rows uint32
}

// LoginWanted holds everything the app needs to find out itself with which SSH server the
// agent speaks (package kexdata). It believes none of it unchecked.
type LoginWanted struct {
	Algo      string // of the signature. Empty: the password is wanted
	SessionID []byte
	// kexdata.Data in a form that SSH can write.
	ClientVersion, ServerVersion, ClientInit, ServerInit []byte
	Packets                                              []byte
	Secret                                               []byte
	HostKey                                              []byte
	HostProof                                            []byte // ProveHostKey
}

type Size struct{ Cols, Rows uint32 }

// Ended is the last message, and the error with which a session ends.
type Ended struct {
	Why    string // one of the following
	Code   uint32 // of the shell, with WhyExit
	Detail string // English, for support. It may come from the device: show it escaped (%q)
}

const (
	WhyExit        = "exit"         // the shell has ended
	WhyClosed      = "closed"       // the person has closed the window
	WhyNoRecording = "no-recording" // the device can't record it, so it doesn't begin
	WhyLogin       = "login"        // wrong user name, password or key
	WhyLoginKind   = "login-kind"   // the SSH server doesn't take this kind of login
	WhyNoSSH       = "no-ssh"       // no SSH server answers on the device
	WhyHostKey     = "host-key"     // the SSH server shows a key that isn't the device's
	WhyTime        = "time"         // the session has lasted as long as it may
	WhyWithdrawn   = "withdrawn"    // the server doesn't allow it any more, or the agent can't ask it
	WhyEnded       = "ended"        // somebody else has ended it. Detail is the name
	WhyNoWindow    = "no-window"    // the server has no permit, and the warning about that can't be shown to whoever sits there, or not any more
	WhyShutDown    = "shut-down"    // the device or its agent is being stopped or started again
	WhyError       = "error"
)

func (e *Ended) Error() string { return fmt.Sprintf("terminal: %s, %d, %q", e.Why, e.Code, e.Detail) }

// Send writes one of the types above.
func Send(m *link.Messages, t link.Type, body any) error { return m.Send(t, ssh.Marshal(body)) }

// Read reads one of them. Fields that are missing and bytes behind the end are errors.
func Read[T any](body []byte) (v T, err error) {
	if err = ssh.Unmarshal(body, &v); err != nil {
		err = fmt.Errorf("terminal: malformed message: %w", err)
	}
	return v, err
}

func NewLoginWanted(algo string, session []byte, d *kexdata.Data) LoginWanted {
	var p []byte
	for _, x := range d.Packets {
		p = append(binary.BigEndian.AppendUint32(p, uint32(len(x))), x...)
	}
	return LoginWanted{Algo: algo, SessionID: session, ClientVersion: d.ClientVersion, ServerVersion: d.ServerVersion,
		ClientInit: d.ClientInit, ServerInit: d.ServerInit, Packets: p, Secret: d.Secret}
}

func (l *LoginWanted) exchange() (*kexdata.Data, error) {
	d := &kexdata.Data{ClientVersion: l.ClientVersion, ServerVersion: l.ServerVersion,
		ClientInit: l.ClientInit, ServerInit: l.ServerInit, Secret: l.Secret}
	for p := l.Packets; len(p) > 0; {
		if len(p) < 4 {
			return nil, errors.New("terminal: malformed key exchange")
		}
		n := binary.BigEndian.Uint32(p)
		if uint64(n) > uint64(len(p)-4) || len(d.Packets) == 8 {
			return nil, errors.New("terminal: malformed key exchange")
		}
		d.Packets = append(d.Packets, p[4:4+n])
		p = p[4+n:]
	}
	return d, nil
}
