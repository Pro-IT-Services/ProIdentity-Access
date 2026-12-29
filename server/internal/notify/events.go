package notify

import (
	"net"
	"strings"

	"proidentity/internal/textsafe"
)

// Kind is one sort of event that can be alerted on.
type Kind string

// Activity of a monitored user, each behind that user's own switch.
const (
	SignedIn     Kind = "user.signed_in"
	Connected    Kind = "user.connected"
	Disconnected Kind = "user.disconnected"
)

// Security events about a person: sent only when that person is monitored, and
// some of them also about every full admin (admins in the definition).
const (
	PushDenied       Kind = "security.push_denied"
	AccountLocked    Kind = "security.account_locked"
	RepeatedFailures Kind = "security.repeated_failures"
	AdminNewAddress  Kind = "security.admin_new_address"
	RoleGranted      Kind = "security.role_granted"
	TwoFactorOn      Kind = "security.2fa_enabled"
	TwoFactorOff     Kind = "security.2fa_disabled"
	PasswordChanged  Kind = "security.password_changed"
	PasskeyAdded     Kind = "security.passkey_added"
	NewDevice        Kind = "security.new_device"
	RevokedDevice    Kind = "security.revoked_device"
)

// System events, not about one monitored person: sent whenever notifications
// are on. Without the first ones, an admin could silence alerts unnoticed. A new
// full admin is one of them: nobody could be monitoring that account yet.
const (
	AdminGranted      Kind = "security.admin_granted"
	SettingsChanged   Kind = "system.settings_changed"
	MonitoringOff     Kind = "system.monitoring_off"
	MonitoringReduced Kind = "system.monitoring_reduced"
	RecipientsChanged Kind = "system.recipients_changed"
	PushFailing       Kind = "system.push_failing"
	UnknownNames      Kind = "system.unknown_names"
	important         Kind = "system.important"
	suppressed        Kind = "system.suppressed"
)

type class int

const (
	classSignIn class = iota
	classConnect
	classDisconnect
	classSecurity
	classSystem
)

type definition struct {
	class    class
	title    string
	category string
	urgent   bool
	// outsider: someone without an account can cause it, so it counts against
	// the hourly cap, and all of them share one group whatever the address.
	outsider bool
	// admins: also sent about a full admin who isn't monitored.
	admins bool
}

var definitions = map[Kind]definition{
	SignedIn:     {class: classSignIn, title: "Sign-in", category: "sign-in", urgent: false},
	Connected:    {class: classConnect, title: "VPN connected", category: "vpn", urgent: false},
	Disconnected: {class: classDisconnect, title: "VPN disconnected", category: "vpn", urgent: false},

	PushDenied:       {class: classSecurity, title: "Sign-in approval denied", category: "security", urgent: true},
	AccountLocked:    {class: classSecurity, title: "Account locked after failed sign-ins", category: "security", urgent: true},
	RepeatedFailures: {class: classSecurity, title: "Repeated failed sign-ins", category: "security", urgent: true},
	AdminNewAddress:  {class: classSecurity, title: "Admin signed in from a new address", category: "security", urgent: false},
	RoleGranted:      {class: classSecurity, title: "Role granted", category: "security", urgent: true},
	TwoFactorOn:      {class: classSecurity, title: "Two-factor sign-in turned on", category: "security", urgent: false, admins: true},
	TwoFactorOff:     {class: classSecurity, title: "Two-factor sign-in turned off", category: "security", urgent: true, admins: true},
	PasswordChanged:  {class: classSecurity, title: "Password changed", category: "security", urgent: false},
	PasskeyAdded:     {class: classSecurity, title: "Passkey added", category: "security", urgent: true, admins: true},
	NewDevice:        {class: classSecurity, title: "New device", category: "security", urgent: false},
	RevokedDevice:    {class: classSecurity, title: "A revoked device tried to connect", category: "security", urgent: false},

	AdminGranted:      {class: classSystem, title: "Admin rights granted", category: "security", urgent: true},
	SettingsChanged:   {class: classSystem, title: "Security settings changed", category: "system", urgent: true},
	MonitoringOff:     {class: classSystem, title: "Monitoring turned off", category: "system", urgent: true},
	MonitoringReduced: {class: classSystem, title: "Some alerts turned off", category: "system", urgent: true},
	RecipientsChanged: {class: classSystem, title: "Alert recipients changed", category: "system", urgent: true},
	PushFailing:       {class: classSystem, title: "Sign-in approvals are failing", category: "system", urgent: false},
	UnknownNames:      {class: classSystem, title: "Many failed sign-ins for unknown names", category: "security", outsider: true},
	important:         {class: classSystem, title: "Important", category: "security", urgent: true},
	suppressed:        {class: classSystem, title: "Too many alerts", category: "system", urgent: false},
}

// Event is something that happened. Only the fields that apply are set.
type Event struct {
	Kind Kind
	// UserID is the person it is about.
	UserID string
	// FullAdmin says that the person was a full admin when it happened, as the
	// same change may have ended that.
	FullAdmin bool
	// Actor is the admin who did it, when someone else did.
	Actor  string
	IP     string
	Device string
	// Server is a VPN server or profile name.
	Server string
	// Note is this server's own words: how someone signed in, what changed.
	Note string
}

// line is one "label: value" of an alert, skipped when there is no value.
func line(b *strings.Builder, label, value string) {
	if value == "" {
		return
	}
	b.WriteString(label)
	b.WriteString(": ")
	b.WriteString(value)
	b.WriteString("\n")
}

// render writes the alert. Anything that came from outside is cleaned: the
// ProIdentity apps turn addresses in the text into links. An unknown name typed
// at sign-in is never included, as people type passwords there.
func render(d definition, ev Event, username, when string) (title, body string) {
	title = d.title
	user := textsafe.Line(username, 64)
	if user != "" {
		title += ": " + user
	}
	var b strings.Builder
	line(&b, "User", user)
	line(&b, "Details", textsafe.Line(ev.Note, 600))
	line(&b, "By", textsafe.Line(ev.Actor, 64))
	line(&b, "VPN", textsafe.Line(ev.Server, 100))
	if ip := net.ParseIP(strings.TrimSpace(ev.IP)); ip != nil {
		line(&b, "From address", ip.String())
	}
	line(&b, "Device", textsafe.Clean(ev.Device, 80))
	line(&b, "Time", when)
	return textsafe.Truncate(title, 200), textsafe.Truncate(strings.TrimRight(b.String(), "\n"), 3500)
}
