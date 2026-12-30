package papers

import (
	"encoding/base64"

	"proidentity/remote/text"
)

// The types of all calls. They stand only here, for Control, app and agent. Bytes are
// base64url without padding, times Unix seconds. docs/internal/first-terminal.md names the
// calls and who may use them.

type Bytes []byte

func (b Bytes) MarshalText() ([]byte, error) {
	return base64.RawURLEncoding.AppendEncode(nil, b), nil
}

func (b *Bytes) UnmarshalText(s []byte) (err error) {
	*b, err = base64.RawURLEncoding.AppendDecode(nil, s)
	return err
}

// Error is the answer of every call that didn't work.
type Error struct {
	Error string `json:"error"` // for people
	Code  string `json:"code"`
	Until int64  `json:"until,omitempty"` // with phone-busy, phone-pause and limit: then it works again
}

const (
	CodeOff          = "off"
	CodeNotAllowed   = "not-allowed"
	CodeNotFound     = "not-found"
	CodeNotConnected = "not-connected"
	CodeInvalid      = "invalid"
	CodeLimit        = "limit"
	CodeFull         = "full"    // the server has no space for recordings now
	CodeStorage      = "storage" // the server can't store or read something now. Later it may work
	CodeOtherPiece   = "other-piece"
	CodeSameHostKey  = "same-host-key" // another device has the same SSH host key
	CodeOldList      = "old-list"      // somebody else has changed the access list meanwhile. Load it and ask the person again
	CodeNoKey        = "no-key"        // this person has no security key that counts
	CodeDenied       = "denied"        // the person has said no on the phone
	CodeNoAnswer     = "no-answer"     // nobody has answered on the phone in time
	CodeNoPhone      = "no-phone"      // ProIdentity has no phone of this person that could answer, or no new one
	CodePhoneBusy    = "phone-busy"    // a request to this person is still open. There is never a second one
	CodePhonePause   = "phone-pause"   // the person has denied twice in a row, or ProIdentity says so
	CodePhoneAway    = "phone-away"    // ProIdentity doesn't answer, or refuses the server's key
	CodeTooFew       = "too-few"       // not enough people may confirm this. The recovery file does it
	CodeGone         = "gone"          // this change or question doesn't wait any more
	CodeRefused      = "refused"       // one of the others has said no
	CodeClock        = "clock"         // the clocks of this computer and of the server differ by more than an hour
	CodeNotReady     = "not-ready"     // something of what remote management needs is missing (Switch.Needs)
	CodeNoAgents     = "no-agents"     // this server has no agent that it could give out (Updates.Trouble)
	CodeUpdating     = "updating"      // the device is just changing to a new version. Try again in a minute
	CodePermit       = "permit"        // this permit doesn't fit to this server. Error says why
	CodeNeedsPermit  = "needs-permit"  // an installer with a domain that no permit of this server names (serverid.MayGo)
	CodeNeeded       = "code"          // the 6-digit code of the person is missing (CodeHeader)
	CodeWrong        = "wrong-code"
	CodeUsed         = "used-code"     // right, but it was used already. The next one counts
	CodePause        = "code-pause"    // too many wrong codes. Until says when the next one is looked at
	CodeNewPhone     = "new-codes"     // the codes come from another phone than before, and nobody has confirmed that yet (NewCodes)
	CodeOnlyKey      = "only-key"      // for critical devices only a security key counts
	CodeOldAgent     = "no-rules"      // the right comes from a rule on this machine, and its agent doesn't know rules yet. It updates itself
	CodeRoles        = "roles-changed" // the panel has taken this person out of a role through which nobody had to agree, and nobody has confirmed that yet
	CodeSamePC       = "same-computer" // the yes comes from the same computer as the question
	CodeNobody       = "nobody-left"   // a rule asks for somebody's yes, and nobody is left who could give it. Those who confirm changes hear of it
)

// Status is GET /api/v1/remote/status. Without the permission remote.use the app shows nothing of
// remote management.
type Status struct {
	State       string   `json:"state"` // State…. Everything below only if it is on
	ServerID    text.ID  `json:"server_id,omitzero"`
	ServerName  string   `json:"server_name,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	Docker      bool     `json:"docker,omitempty"` // it runs in containers, so root types another line. Also before it is on
	// Permit is the one that the server shows its devices. Whether it is good, the app decides itself (serverid.Judge).
	Permit  *text.Signed `json:"permit,omitempty"`
	*Server              // main_key and papers
	// Local are the addresses of the private port for installers (ForInstaller), while somebody without a certificate gets an answer there.
	Local []string `json:"local,omitempty"`
}

const (
	StateOff     = "off"
	StateSetup   = "setup"   // the ports are open, and a full admin has to set it up in the app
	StateConfirm = "confirm" // set up, and somebody has to type the code on the server
	StateOn      = "on"
)

const (
	// The page is shown with PermissionUse: full admins, those whom somebody has invited or who still have to register a security key or a
	// phone, and people of the access list who may do anything there. Whoever has no right gets nothing, not even the server's name.
	PermissionUse    = "remote.use"
	PermissionManage = "remote.access.manage" // may confirm steps of the access list
	PermissionList   = "remote.sessions.read" // the running connections
	PermissionEnd    = "remote.sessions.end"
	PermissionPanel  = "remote.panel" // the pages in the web panel: full admins
	// These two hang on the signed list, not on being an administrator.
	PermissionWatch      = "remote.sessions.watch"
	PermissionRecordings = "remote.recordings.view"
)

// Settings is what a device makes of its line or its installer, once it has asked the server who it is
// (JoinSettings).
type Settings struct {
	Address string `json:"address"` // where the device asks its questions, as in the browser
	// Local are the addresses of the server's private port in its installer (Local). It asks there first.
	Local []string `json:"local,omitempty"`
	Server
	Installer text.ID  `json:"installer"`
	JoinCode  string   `json:"join_code"`
	Group     *text.ID `json:"group,omitempty"`  // of its installer. None: a line for one device
	Secret    *text.ID `json:"secret,omitempty"` // of its installer (WithSecret). It never leaves the device, only ProofOf does
}

// Device is one line of GET /v1/app/devices, which gives []Device sorted by name: the devices on which this person has a right that counts
// now. Whoever may confirm changes gets all of them.
//
// Two kinds stand there for another reason, only with ID, Name, System, Connected, Entry and Through, and the app shows no line for them
// (access.List.Sees): the one that reaches a device without a program of ours, because the app connects to it, checks its keys and says who
// sees a password there; and for whoever sees recordings every device, because only so the app notices that the server hides some of them.
type Device struct {
	ID        text.ID `json:"id"`
	Name      string  `json:"name"`
	Computer  string  `json:"computer"`        // as the device calls itself
	System    string  `json:"system"`          // for example linux-amd64
	Agent     string  `json:"agent,omitempty"` // version of its agent, as the server knows it. Alerts go by what the device has signed (update.Late)
	Version   string  `json:"system_version"`  // for example Debian GNU/Linux 12
	Connected bool    `json:"connected"`       // the agent's stream of events is open now
	LastSeen  int64   `json:"last_seen"`       // 0 = never
	Gone      int64   `json:"gone,omitempty"`  // then somebody has taken the agent away there (text.QuestionGone)
	Keys      Bytes   `json:"keys"`            // text.KeyAgent, for the short code
	Entry     Bytes   `json:"entry,omitempty"` // text.AccessDevice. The app checks it with access.List.Device
	// A device without a program of ours has no Keys, and its Entry is a text.AccessTarget (access.List.Target).
	// ID is the one in there. Connected and LastSeen are those of the device that reaches it.
	Through text.ID      `json:"through,omitzero"` // that device
	Found   *text.Signed `json:"found,omitempty"`  // text.AccessFound. Missing: nobody has looked there yet
	// Desktop: a Windows Server with our agent on which Remote Desktop is switched on now (Can).
	Desktop bool `json:"desktop,omitempty"`
	// Rules: its agent, or that of the one that reaches it, knows rules (Can). Without that nothing opens that comes only from one, until
	// it has updated itself.
	Rules bool `json:"rules,omitempty"`
	// Outside: it is connected through the tunnel now. Blocked, if it isn't: since when it reaches us over 443, but not the tunnel. Then
	// its network lets no UDP through, or our router doesn't forward the port.
	Outside bool   `json:"outside,omitempty"`
	Blocked int64  `json:"blocked,omitempty"`
	Way     string `json:"way,omitempty"` // Can.Way, while it is connected. None: an agent before 0.8.1
	// Shut is our private port, if it reaches us over 443, but not that port, and computers outside are switched off. POST /v1/app/outside
	// switches them on, with the address of the server.
	Shut uint16 `json:"shut,omitempty"`
}

// Can is the body of POST /v1/agent/can: what a device can do beside its kind of system. It says so over each
// new link and whenever it has changed. It is only for the button in the app: the device decides itself.
type Can struct {
	Desktop bool `json:"desktop"`
	Rules   bool `json:"rules,omitempty"` // it gives what comes only from a rule on one machine (access.Rule). Agents before 0.8.1 don't say it
	// Way is how its link goes: Way…. The device sees that itself, by the network card that the link goes through (package direct).
	Way string `json:"way,omitempty"`
}

const (
	WayLocal   = "local"   // to the private port, directly in the local network
	WayVPN     = "vpn"     // to the private port, through a VPN or anything that isn't a real network card
	WayOutside = "outside" // through the tunnel
)

// AskSession is the body of POST /v1/app/sessions.
type AskSession struct {
	Agent text.ID `json:"agent,omitzero"` // Device.ID, also of one without a program of ours. Not needed with a kind that names a session
	Kind  string  `json:"kind"`           // text.SessionTerminal or one of the others beside it
	Watch text.ID `json:"watch,omitzero"` // the running session, with text.SessionWatch
	// Abilities are those that this person has on the device (access.List.Abilities). One touch
	// approves them together with the session.
	Abilities []string `json:"abilities,omitempty"`
	// Why is the person's own line, exactly if others have to agree (access.List.Asks): with a critical device (text.CheckWhy), or by a rule
	// (text.CheckName, so that a phone can show it).
	Why string `json:"why,omitempty"`
}

// Granted is its answer.
type Granted struct {
	Ticket text.Signed `json:"ticket"` // text.TicketSession
}

// Event is one line of GET /v1/agent/events.
type Event struct {
	Do      string       `json:"do"`
	Session text.ID      `json:"session,omitzero"`
	Ticket  *text.Signed `json:"ticket,omitempty"`
	// Approval of the session's person, with DoTicket. The device checks it itself.
	Approval *Approval `json:"approval,omitempty"`
	// Others have said yes to it, for a critical device or by a rule. The device checks these, too.
	Others []Approval `json:"others,omitempty"`

	Target text.ID `json:"target,omitzero"` // with DoLook

	By  string `json:"by,omitempty"`  // with DoEnd: the username, if a person has ended it
	Why string `json:"why,omitempty"` // with DoEnd: otherwise why the server ends it, in English
}

const (
	DoValue  = "value"  // give a one-time value for this session: POST /v1/agent/value
	DoTicket = "ticket" // open this session now
	DoEnd    = "end"    // this session ends now
	DoAccess = "access" // the access list has new steps: load them, and end what isn't allowed any more
	DoLook   = "look"   // look at this target, which stands in the signed list: POST /v1/agent/look
	DoUpdate = "update" // ask for updates now (text.QuestionUpdate)
)

// Seen is what a device has found at a target: the body of POST /v1/agent/look, and the answer to
// POST /v1/app/targets/{id}/look. Then the app sends the text.AccessFound of it, as text.Signed, to
// POST /v1/app/targets/{id}/found.
type Seen struct {
	Target text.ID      `json:"target"`
	Seen   *text.Signed `json:"seen,omitempty"` // text.LinkSeen
	Why    string       `json:"why,omitempty"`  // Look…, if there is nothing to sign
}

const (
	LookNoName   = "no-name"   // the device in between doesn't know this name
	LookOwn      = "own"       // this is the device in between itself, or our server
	LookNoNLA    = "no-nla"    // only a Remote Desktop that shows its screen before anybody has signed in
	LookNoAnswer = "no-answer" // nothing answers there on any of the ports, or nothing that we understand
)

// LookWhys are all of them.
var LookWhys = []string{LookNoName, LookOwn, LookNoNLA, LookNoAnswer}

// HostKey is one line of POST /v1/agent/hostkeys, the first call of a device over a new link:
// all its SSH host keys. The private half has signed text.LinkHostKey.
type HostKey struct {
	Key   Bytes `json:"key"` // as SSH writes it
	Proof Bytes `json:"proof"`
}

// Value is the body of POST /v1/agent/value.
type Value struct {
	Session text.ID `json:"session"`
	Value   Bytes   `json:"value"` // 32 random bytes
}

// GoOn is the body of POST /v1/agent/session, every 20 seconds while a session runs. Every
// answer but 204 ends the session at once.
type GoOn struct {
	Session text.ID `json:"session"`
	Gap     bool    `json:"gap,omitempty"` // the device can't store the recording now
	// Nothing is the last word about a session that has ended before anybody could see something: why, as in
	// text.SeenSession. It is for the log.
	Nothing string `json:"nothing,omitempty"`
}

// Copying is the body of POST /v1/agent/files, before the first byte of each copy. Without 204
// nothing is copied. Names never go to the server.
type Copying struct {
	Session text.ID `json:"session"`
	To      bool    `json:"to"` // to the device, otherwise from it
	Files   uint32  `json:"files"`
	Bytes   uint64  `json:"bytes"`
}

// Running is one line of GET /v1/app/sessions and GET /api/v1/remote/sessions, oldest first.
// Somebody who watches is a line, too, and stands in Watchers of the watched session. Agent is the ID of
// its line in the list of devices. Through is the name of the device in between, if Device has no program
// of ours.
type Running struct {
	Session  text.ID  `json:"session"`
	Kind     string   `json:"kind"`
	Agent    text.ID  `json:"agent"`
	Device   string   `json:"device"`
	Through  string   `json:"through,omitempty"`
	Person   string   `json:"person"` // user ID
	Username string   `json:"username"`
	Computer string   `json:"computer"`
	Since    int64    `json:"since"`
	Watchers []string `json:"watchers"`
	Gap      bool     `json:"gap"`
}

// BeginRecording is the body of POST /v1/agent/recordings, for a new recording and to ask
// where to go on after a break. The answer is NextPiece.
type BeginRecording struct {
	Piece Bytes `json:"piece"` // the first one
	Half  Bytes `json:"half"`  // the server's half of the key, 32 bytes
}

type NextPiece struct {
	Next uint64 `json:"next"` // number of the piece that the server wants now
}

// Recording is what the server says about one. Whether it is true, only playing it shows. Agent and Keys
// are always those of the device that has recorded it: with Through that one, and not Device.
type Recording struct {
	Session  text.ID `json:"session"`
	Kind     string  `json:"kind"`
	Agent    text.ID `json:"agent"`
	Device   string  `json:"device"`
	Through  string  `json:"through,omitempty"`
	Keys     Bytes   `json:"keys,omitempty"` // text.KeyAgent, for the short code of a device this app doesn't know. Not in the panel
	Username string  `json:"username"`
	Computer string  `json:"computer"`
	Began    int64   `json:"began"`
	Until    int64   `json:"until"` // of the last piece
	Pieces   uint64  `json:"pieces"`
	Size     int64   `json:"size"`
	State    string  `json:"state"`

	// What the device has signed about it (text.RecordingSeen), for the panel. The app reads that itself. Seen: since when there was
	// something to see. Nothing: why there never was. Neither: nobody knows, so it counts as seen.
	Seen    int64  `json:"seen,omitempty"`
	Nothing string `json:"nothing,omitempty"`
	// Shows is the keys hash of the device without our program that it shows, if there is one (Through). Nil: nobody knows it any more. Not in the panel.
	Shows *text.Hash `json:"shows,omitempty"`
	// Critical: what it shows is a critical device, or was at any time since then. So no code from the phone opens it. Only in the app's list.
	Critical bool `json:"critical,omitempty"`
}

const (
	RecordingRuns       = "runs"
	RecordingComplete   = "complete"   // the end is there
	RecordingIncomplete = "incomplete" // it isn't, and the session doesn't run. The rest may still come
)

// Recordings is GET /v1/app/recordings, newest first.
type Recordings struct {
	Recordings []Recording `json:"recordings"`
	// Sessions is each device's own signed list, text.RecordingSessions. With
	// recording.Missing the app finds what the server doesn't have.
	Sessions []DeviceSessions `json:"sessions"`
	// Cleared are those that the server has deleted in the last 90 days, because space was short. Only it says so.
	Cleared []text.ID `json:"cleared,omitempty"`
}

type DeviceSessions struct {
	Agent  text.ID     `json:"agent"`
	Device string      `json:"device"`
	Keys   Bytes       `json:"keys"`
	Signed text.Signed `json:"signed"`
	// Seen is text.RecordingSeen, if the device's program is newer than 0.8.0.
	Seen *text.Signed `json:"seen,omitempty"`
}

// OpenRecording is the body of POST /v1/app/recordings/open.
type OpenRecording struct {
	Session text.ID `json:"session"`
	Reason  string  `json:"reason"` // 3 to 200 characters
}

// Opened is its answer. The pieces come from GET /v1/app/recordings/{session}.
type Opened struct {
	Half Bytes `json:"half"`
}

// LogEntry is one line of GET /api/v1/remote/events, newest first.
type LogEntry struct {
	ID       int64  `json:"id"`
	At       int64  `json:"at"`
	Kind     string `json:"kind"`
	Username string `json:"username"` // who did it. "": the device or the server
	Computer string `json:"computer"`
	Device   string `json:"device"`
	Through  string `json:"through,omitempty"` // as in Running
	Session  string `json:"session"`
	Detail   string `json:"detail"`
}
