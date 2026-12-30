// Package reach is the language between app and the device in between for a device on which no program of
// ours runs, and both sides of it: its web page, its Remote Desktop (RDP) or its VNC. The device in between
// carries only bytes to that one address. The app speaks HTTP, TLS and RDP itself, so nobody on the way reads
// what is encrypted.
//
// The Remote Desktop of a device with our agent uses the same messages, with three differences: DesktopReady
// comes first, the port is 0, and the agent itself sees what passes and records it (package agent/rdp). So the
// app sends no pictures.
//
//	app    -> device  Connect        a new connection to one of the ports of the page
//	device -> app     Connected      it is there, or why not
//	either -> other   Bytes, Taken   what the browser and the page say, and how much was passed on
//	either -> other   Closed         nothing more comes. Each side says it once
//	app    -> device  link.ScreenPicture   what the window shows, for the recording and for those who watch
//	app    -> device  Same           the window still shows the same
//	device -> app     Whole          the next picture has to be a whole one
//	app    -> device  Opened         the address of a page that was opened, without what was typed
//	app    -> device  Saved          a file of a page: the person saves it, it is there, or it was broken off
//	app    -> device  Copying, File  files in the clipboard of a Remote Desktop: a copy begins, and what becomes of each
//	app    -> device  Checked        what a scanner has said about files of that copy
//	device -> app     Ready          its own Remote Desktop is there, and this is its certificate
//	either -> other   Value          its own Remote Desktop: for the next copy of files to whoever says it (files.Go)
//	app    -> device  Checked        the same, before Windows gets the files, and for those from there afterwards
//	either -> other   files...       the folders of the desktop, as with a screen (package files)
//	device -> app     link.Watched   who watches now, as with a terminal
//	either -> other   link.End       terminal.Ended. Nothing comes after it
//
// Bodies are the fields below as SSH writes them (terminal.Send), Opened is only text, Same and Whole are
// empty. RDP and VNC have exactly one connection, and neither Opened nor Saved. Copying and File are only for RDP
// through a device in between, with the right for the direction, and the body of File is files.Fact. Anything else, and everything
// beyond a limit, ends the session.
package reach

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"proidentity/remote/access"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

const (
	MaxBytes = 32 << 10 // of one message
	// Window is how much of one connection may be on its way. So a slow one never holds up the others.
	Window = 256 << 10
	// MaxStreams is how many connections a page may have at a time.
	MaxStreams = 64
	maxOpened  = 500
)

type Connect struct{ Stream, Port uint32 } // Stream: 1, 2, 3 ...

type Connected struct {
	Stream uint32
	Why    string // empty: it is there. Otherwise English, for support
}

type Bytes struct {
	Stream uint32
	Data   []byte
}

type Taken struct{ Stream, Count uint32 }

type Closed struct{ Stream uint32 }

type Ready struct {
	Certificate []byte // SHA-256 of what the RDP server shows now. The app takes no other
	Name        string // the app gives it as the name of its computer, and then there are the folders of the desktop, too. Empty: there are none
}

type Copying struct {
	To    bool // to the target
	Files uint32
	Bytes uint64
	Copy  []byte // the app's random value for results of a scanner, or none: nothing is checked
}

type Value struct{ Copy []byte } // random, 32 bytes

type Checked struct {
	To      bool
	Results []byte // scan.Pack. Empty: no more come
	Threat  string // with none: the copy ends because of this file, perhaps before anything was offered. What was found in it stands in the results before
}

type Saved struct {
	How  string // Saving, IsSaved or Unsaved. The recording has the same words
	Name string // as the person has called it, without the folder. Only one that files.CheckName takes
	Size uint64 // so much has come
}

const (
	Saving  = "saving"
	IsSaved = "saved"
	Unsaved = "unsaved"
)

// WhyForbidden: something came that our program never lets through, so it has ended the session.
const WhyForbidden = "forbidden"

// WhyLost: the app has said nothing about its window for 15 s. The line is broken, or its computer was asleep.
const WhyLost = "lost"

// Why a session with a desktop ends, beside the words in package terminal. WhyOf gives them.
const (
	WhyNoDesktop  = "no-desktop" // Remote Desktop is switched off there, or this device isn't a server
	WhyNoNLA      = "no-nla"     // it shows its screen before anybody has signed in, so it isn't opened
	WhyChanged    = "changed"    // another certificate than the one that counts
	WhyAccount    = "account"    // the account is switched off, locked or has run out
	WhyPassword   = "password"   // the password has to be changed first
	WhyRestricted = "restricted" // the password may be right, but not now, not from here, or not with NTLM (Protected Users)
	WhyNoRight    = "no-right"   // this account may not use Remote Desktop there
	WhyTaken      = "taken"      // somebody has signed in with the same account elsewhere and has got this desktop
	WhySignedOut  = "signed-out" // the person has signed out in Windows
	WhyLeft       = "left"       // the person has chosen "Disconnect" in Windows. The desktop stays
	WhyIdle       = "idle"       // Windows ends desktops that nobody uses
	WhyNotOpened  = "not-opened" // it has taken the login, or not even answered it, but no desktop came for minutes
	WhyFrozen     = "frozen"     // it sends no picture any more, so nobody would see what keys and clicks do
	WhyWindows    = "windows"    // an administrator there, or Windows itself, has ended it
)

// ByApp stands before a reason that only the app knows, because the device in between can't read what the target says. It signs
// that as the app's word, and whoever shows it says so.
const ByApp = "app:"

// WhyOf translates the numbers of FreeRDP (freerdp_get_last_error). Those of Windows itself (Set Error Info)
// are the same with class 1. What isn't here is terminal.WhyError.
func WhyOf(number uint32) string {
	switch number {
	case 0x20014, 0x20015:
		return terminal.WhyLogin
	case 0x20009, 0x20017, 0x2001f: // the first one is also everything that FreeRDP has no number for
		return WhyRestricted
	case 0x20012, 0x20018, 0x20019, 0x20010:
		return WhyAccount
	case 0x2000e, 0x2000f, 0x20013:
		return WhyPassword
	case 0x10009, 0x2000a, 0x20016, 0x2001a:
		return WhyNoRight
	case 0x2000b: // our helper says this, before the login
		return WhyChanged
	case 0x2000c:
		return WhyNoNLA
	case 0x2001c:
		return WhyNotOpened
	case 0x10005:
		return WhyTaken
	case 0x1000c:
		return WhySignedOut
	case 0x1000b:
		return WhyLeft
	case 0x10003, 0x10004, 0x1001c:
		return WhyIdle
	case 0x10001, 0x10002, 0x10006, 0x10007:
		return WhyWindows
	case 0x10019, 0x1001a:
		return terminal.WhyShutDown
	}
	return terminal.WhyError
}

var (
	// ErrElsewhere: a page has led to another place than its own device.
	ErrElsewhere = errors.New("reach: this address doesn't belong to the device")
	// ErrChanged: somebody may stand in between, or the device has got a new one.
	ErrChanged = errors.New("reach: the device shows another certificate than when it was added")
)

// Page is the one rule for what the window of a device may load: its own address, on the ports where a
// page was found, encrypted exactly where it was so then. address is host and port as a page names them.
// Everything else is refused, wherever a page leads.
func Page(t access.Target, encrypted bool, address string) (w text.FoundWeb, err error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || t.Found == nil || !strings.EqualFold(host, t.Address) && host != t.Found.Address {
		return w, ErrElsewhere
	}
	for _, w := range t.Found.Web {
		if port == strconv.FormatUint(w.Port, 10) && encrypted == (w.Certificate != nil) {
			return w, nil
		}
	}
	return w, ErrElsewhere
}

// Start is the address with which the window begins: the encrypted page, if there is one. It is always the IP
// address that was found, because a browser takes no certificate of ours for some names: all in .dev and
// .app, and those of companies that have asked for it.
func Start(t access.Target) string {
	first := t.Found.Web[0]
	for _, w := range t.Found.Web {
		if w.Certificate != nil {
			first = w
			break
		}
	}
	u := url.URL{Scheme: "http", Host: net.JoinHostPort(t.Found.Address, strconv.FormatUint(first.Port, 10)), Path: "/"}
	if first.Certificate != nil {
		u.Scheme = "https"
	}
	if first.Certificate != nil && first.Port == 443 || first.Certificate == nil && first.Port == 80 {
		if u.Host = t.Found.Address; strings.Contains(u.Host, ":") {
			u.Host = "[" + u.Host + "]"
		}
	}
	return u.String()
}

// TLS is how the app speaks with an encrypted page. Who has signed the certificate, what name stands in
// it and whether it has expired doesn't matter: only the one that was there when somebody added the
// device counts. Old encryption is used only where the list allows it.
func TLS(w text.FoundWeb) *tls.Config {
	c := &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error {
		if w.Certificate == nil || sha256.Sum256(s.PeerCertificates[0].Raw) != *w.Certificate {
			return ErrChanged
		}
		return nil
	}}
	if w.Old {
		OldTLS(c)
	}
	return c
}

// OldTLS allows everything that Go still knows.
func OldTLS(c *tls.Config) {
	c.MinVersion = tls.VersionTLS10
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		c.CipherSuites = append(c.CipherSuites, s.ID)
	}
}

const typed = "?…" // stands for everything behind it

// opened is an address as the recording has it. What stands behind the question mark may be what somebody
// has typed into a form, so it is left out.
func opened(u *url.URL) string {
	s := (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
	if len(s) > maxOpened {
		s = s[:maxOpened]
	}
	if u.RawQuery != "" {
		s += typed
	}
	return s
}

// checkOpened is the other side of it: nothing typed, and an address of this device.
func checkOpened(t access.Target, s string) error {
	u, err := url.Parse(strings.TrimSuffix(s, typed))
	if err != nil || len(s) > maxOpened+len(typed) || opened(u) != strings.TrimSuffix(s, typed) {
		return fmt.Errorf("reach: %q isn't an address for the recording", s[:min(len(s), 100)])
	}
	_, err = Page(t, u.Scheme == "https", hostPort(u))
	return err
}

func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return net.JoinHostPort(u.Hostname(), port)
}
