package papers

import (
	"errors"
	"net/netip"

	"proidentity/remote/approval"
	"proidentity/remote/text"
)

// The types of stage 3: who may do what, security keys, approvals, adding devices. As in api.go.

// Approval is the signature of a security key, or the answer of a phone. What was signed isn't
// part of it: whoever checks builds that text itself.
type Approval struct {
	KeyID     Bytes          `json:"key_id,omitempty"`
	AuthData  Bytes          `json:"auth_data,omitempty"`
	Signature Bytes          `json:"signature,omitempty"`
	Phone     *PhoneApproval `json:"phone,omitempty"`
	// Computer is instead of all these the signature of the app on a computer of somebody who confirms with the code from the phone. The code itself
	// goes only to the server, in CodeHeader, and is never passed on.
	Computer *ComputerApproval `json:"computer,omitempty"`
}

// CodeHeader is the header of a request with the 6-digit code that belongs to a signature in it.
const CodeHeader = "Proidentity-Code"

type ComputerApproval struct {
	ID        Bytes `json:"id"`
	Signature Bytes `json:"signature"`
}

// PhoneApproval is what ProIdentity passes on, in its original bytes.
type PhoneApproval struct {
	Payload    Bytes            `json:"payload"`
	Signatures []PhoneSignature `json:"signatures"`
}

type PhoneSignature struct {
	KeyID     string `json:"key_id"`
	Alg       string `json:"alg"`
	Signature Bytes  `json:"signature"`
}

func ByKey(s approval.Signature) Approval {
	return Approval{KeyID: s.Key[:], AuthData: s.AuthData, Signature: s.Signature}
}

func ByPhone(a approval.PhoneAnswer) Approval {
	p := PhoneApproval{Payload: a.Payload}
	for _, s := range a.Signatures {
		p.Signatures = append(p.Signatures, PhoneSignature{s.KeyID, s.Alg, s.Signature})
	}
	return Approval{Phone: &p}
}

func ByComputer(s approval.ComputerSignature) Approval {
	return Approval{Computer: &ComputerApproval{ID: s.Computer[:], Signature: s.Signature}}
}

// OnComputer gives the signature of the app on a computer. An approval has one kind of signature.
func (a Approval) OnComputer() (s approval.ComputerSignature, err error) {
	if a.Computer == nil || a.Phone != nil || len(a.KeyID)+len(a.AuthData)+len(a.Signature) > 0 || len(a.Computer.ID) != len(s.Computer) {
		return s, errors.New("papers: this isn't the signature of a computer")
	}
	return approval.ComputerSignature{Computer: text.Hash(a.Computer.ID), Signature: a.Computer.Signature}, nil
}

// Key gives the signature of a security key.
func (a Approval) Key() (s approval.Signature, err error) {
	if a.Phone != nil || a.Computer != nil || len(a.KeyID) != len(s.Key) {
		return s, errors.New("papers: this isn't the signature of a security key")
	}
	return approval.Signature{Key: text.Hash(a.KeyID), AuthData: a.AuthData, Signature: a.Signature}, nil
}

// Answer gives what a phone has signed.
func (p PhoneApproval) Answer() approval.PhoneAnswer {
	a := approval.PhoneAnswer{Payload: p.Payload}
	for _, s := range p.Signatures {
		a.Signatures = append(a.Signatures, approval.PhoneSignature{KeyID: s.KeyID, Alg: s.Alg, Signature: s.Signature})
	}
	return a
}

// Step is one step of the access list (access.Next): either the whole list, signed by the main
// key, or a change with the security key of one person. A change that needs two waits in the list, and the
// second one signs a step of his own (text.AccessAnswer).
type Step struct {
	Whole *text.Signed `json:"whole,omitempty"`
	Text  Bytes        `json:"text,omitempty"` // text.ApprovalAccess
	By    *Approval    `json:"by,omitempty"`
}

// Asked is a text that somebody has to approve, as the server would like it. The app reads it,
// compares every value that it knows itself (access.Fits), and signs only then.
type Asked struct {
	Text Bytes `json:"text"`
}

// Locked is a person's own private key, locked by one security key (appside.LockPersonal) or for one computer
// (appside.LockForComputer). The server keeps it and can't look into it.
type Locked struct {
	Key  Bytes `json:"key"`            // key ID, or the ID of the computer
	Salt Bytes `json:"salt,omitempty"` // text.Random, for approval.Salt. None: for a computer
	Box  Bytes `json:"box"`
}

// SetupAsk is the body of POST /api/v1/remote/setup/ask. The app has just made the main key.
type SetupAsk struct {
	MainKey text.Pair `json:"main_key"`
}

type SetupAsked struct {
	Paper    Bytes `json:"paper"`    // text.PaperWorkingKeys, for the main key to sign
	Register Bytes `json:"register"` // text.ApprovalRegisterKey, for the first security key
}

// Setup is the body of POST /api/v1/remote/setup. It counts once somebody has typed the short code
// of the first step on the server (access.Code).
type Setup struct {
	MainKey    text.Pair   `json:"main_key"`
	Paper      text.Signed `json:"paper"`
	First      Step        `json:"first"`
	Secret     Approval    `json:"secret"` // as in NewKey, also of a computer
	Locked     Locked      `json:"locked"`
	Recordings Bytes       `json:"recordings"` // the recordings key, locked for the first admin
	Recovery   Bytes       `json:"recovery"`   // and for the recovery file
}

// NewKey is the body of POST /v1/app/keys: a security key that waits until somebody confirms it, or the own key of the app on a computer.
type NewKey struct {
	Register Bytes    `json:"register"`         // text.ApprovalRegisterKey, as asked
	Object   Bytes    `json:"object,omitempty"` // what the key has sent, with the maker's proof. Not of a computer
	Secret   Approval `json:"secret"`           // the same text signed once more, with the recording secret. A computer signs it only once
	HPKE     Bytes    `json:"hpke"`             // the person's own key (text.KeyPersonal), or the present one
	Locked   Locked   `json:"locked"`           // its private half, for this security key. Of a further computer: none, that is the work of the first one
	// Computer is instead of a security key, for somebody who confirms with the code from the phone. Proof: the person has typed there what
	// another computer of the same person shows (ComputerProof), so nobody compares anything.
	Computer *NewComputer `json:"new_computer,omitempty"`
	Proof    Bytes        `json:"proof,omitempty"`
}

// NewComputer is a text.AccessComputer.
type NewComputer struct {
	Name string `json:"name"`
	Key  Bytes  `json:"key"`
	HPKE Bytes  `json:"hpke"`
}

func ComputerOf(c text.AccessComputer) *NewComputer {
	return &NewComputer{Name: c.Name, Key: c.Key[:], HPKE: c.HPKE[:]}
}

// Access is what stands in the list then.
func (c NewComputer) Access() (a text.AccessComputer, err error) {
	if len(c.Key) != len(a.Key) || len(c.HPKE) != len(a.HPKE) {
		return a, errors.New("papers: the keys of the computer have the wrong length")
	}
	return text.AccessComputer{Name: c.Name, Key: text.P256Key(c.Key), HPKE: text.HPKEKey(c.HPKE)}, text.CheckName(c.Name)
}

// Invitation is the body of POST /v1/app/computers: somebody wants to use a further computer, and this one shows a code for it. GET
// /api/v1/remote/computer gives it to the new one, which finds out with the typed code whether this is the right server.
type Invitation struct {
	Proof Bytes `json:"proof"` // InvitationProof
}

// WaitingKey is a new security key as those see it who may confirm it. Their app checks it like
// the server (attest) and shows the short code of its key ID, which its owner reads out.
type WaitingKey struct {
	Person   string `json:"person"`
	Username string `json:"username"`
	Name     string `json:"name,omitempty"`
	Computer string `json:"computer"`
	Asked    int64  `json:"asked"`
	Register Bytes  `json:"register"`
	Object   Bytes  `json:"object,omitempty"`
	HPKE     Bytes  `json:"hpke"`
	// New is instead of Object the own key of the app on a computer, as in NewKey, with its Proof and the signature over Register.
	// Address: where it asks from.
	New     *NewComputer `json:"new_computer,omitempty"`
	Secret  *Approval    `json:"secret,omitempty"`
	Proof   Bytes        `json:"proof,omitempty"`
	Address string       `json:"address,omitempty"`
	// Root: somebody has typed its code on the server. Needed only for the second person who may confirm
	// (as long as access.List.Two is false).
	Root bool `json:"root,omitempty"`
}

// WaitingPhone is a phone that approves through ProIdentity and that nobody has confirmed yet, as its
// owner's app and those who may confirm it see it. Whoever relies on it checks it (access.NewPhone).
type WaitingPhone struct {
	Person   string        `json:"person"`
	Username string        `json:"username"`
	Name     string        `json:"name,omitempty"`
	Server   string        `json:"server"` // its name. Phone and app show these three
	Computer string        `json:"computer"`
	Asked    int64         `json:"asked"`
	Register Bytes         `json:"register"` // text.ApprovalRegisterPhone
	Key      Bytes         `json:"key"`      // the phone's public key, as ProIdentity lists it (text.P256Key)
	Answer   PhoneApproval `json:"answer"`
	// Reset: ProIdentity says that this phone came after a reset of the account, and no earlier one has confirmed
	// it. Whoever compares the code is warned. It is never a reason to accept one, nor is it when it is missing.
	Reset bool `json:"reset,omitempty"`
}

// Access is GET /v1/app/access?after=N.
type Access struct {
	Steps      []Step       `json:"steps"`                // after number N, or from the newest whole list on
	Locked     []Locked     `json:"locked,omitempty"`     // this person's
	Recordings Bytes        `json:"recordings,omitempty"` // the recordings key, locked for this person
	Waiting    []WaitingKey `json:"waiting,omitempty"`    // only for people who may confirm. Everybody sees their own
	// Phones wait like that, too. AddPhone: the server has a key for ProIdentity that can do it.
	Phones   []WaitingPhone `json:"phones,omitempty"`
	AddPhone bool           `json:"add_phone,omitempty"`
	// Newer is only there after this server was put back to an older state: the number of the list
	// that a device knows. A whole list signed by the main key then needs a higher number.
	Newer uint64 `json:"newer,omitempty"`
	// NewerOn is the name of that device, and NewerBy are the usernames of those who have signed what is newer there, as this
	// server says. None: the main key.
	NewerOn string   `json:"newer_on,omitempty"`
	NewerBy []string `json:"newer_by,omitempty"`
	// Entries are the texts of the devices that stand in changes that wait (text.AccessDevice, AccessTarget), for
	// those who may confirm. The app takes only those that fit (access.EntryOf).
	Entries []Bytes `json:"entries,omitempty"`
	// Older are the recordings keys before the present one, the newest last. Box and Mine are only for those who see
	// recordings. Recovery, here and in each of Older, is the key locked for the recovery file: everybody who may confirm gets it.
	Older    []OlderKey `json:"older,omitempty"`
	Recovery Bytes      `json:"recovery,omitempty"`
	Docker   bool       `json:"docker,omitempty"` // as in Status
	// Rules: this server knows rules on one machine (access.Rule). One before 0.8.1 takes no step with one.
	Rules bool `json:"rules,omitempty"`
	// NewCodes are the people whose codes don't count at the moment, because they come from another phone than before: this one, and
	// for those who may confirm all others, too.
	NewCodes []NewCodes `json:"new_codes,omitempty"`
}

// NewCodes is somebody's new second factor. It counts once a security key, somebody else who may confirm, the recovery file, or root has
// confirmed it: POST /v1/app/codes/ask with an AskCodes, and POST /v1/app/codes with an ApprovedCodes.
type NewCodes struct {
	Person   string `json:"person"`
	Username string `json:"username"`
	Code     string `json:"code"` // for root: proidentity remote confirm CODE
}

type AskCodes struct {
	Person string `json:"person"`
}

// ApprovedCodes: Text is a text.ApprovalCodes, as asked.
type ApprovedCodes struct {
	Text     Bytes    `json:"text"`
	Approval Approval `json:"approval"`
}

// OlderKey is an earlier recordings key, locked for one after it. So whoever has the present one opens
// everything (appside.AllRecordings), and the server nothing. But nobody sees whether whoever has made a new key has really
// locked the one before in Box. So the server also keeps that one as it was locked until then, and no single person can
// close what was recorded before.
type OlderKey struct {
	Key      Bytes `json:"key"` // its public half (text.HPKEKey)
	Box      Bytes `json:"box,omitempty"`
	Mine     Bytes `json:"mine,omitempty"`     // for this person
	Recovery Bytes `json:"recovery,omitempty"` // for the recovery file
}

// NewStep is the body of POST /v1/app/access. What stands beside a step that waits, the server keeps with it and
// gives to nobody before the change counts.
type NewStep struct {
	Step
	Devices    []Bytes          `json:"devices,omitempty"`    // text.AccessDevice of each device in it
	Targets    []Bytes          `json:"targets,omitempty"`    // text.AccessTarget of each device without a program of ours
	Locked     []Locked         `json:"locked,omitempty"`     // for a further key of one's own
	Recordings map[string]Bytes `json:"recordings,omitempty"` // by user ID: the recordings key, locked for this person
	// With a new recordings key (appside.NewRecordingsKey): what it opens (Key and Box), and the new one for the recovery file.
	Older    []OlderKey `json:"older,omitempty"`
	Recovery Bytes      `json:"recovery,omitempty"`
}

// Asks is GET /v1/app/asks: what waits for a yes of this person, beside the changes that stand in the list, and
// what this person has asked for.
type Asks struct {
	Connections []AskedConnection `json:"connections"`
	Limited     []AskedLimited    `json:"limited"`
}

// AskedConnection is a connection that waits for others, because its device is a critical one or by a rule. Their app checks it
// (access.List.ToAgree) before it shows it, and signs exactly Text: POST /v1/app/sessions/{session}/agree with an Approval, or
// …/agree/phone, and GET …/agree until the phone has answered. Whoever is asked by a rule doesn't have to see the device.
type AskedConnection struct {
	Session  text.ID  `json:"session"`
	Text     Bytes    `json:"text"`     // text.ApprovalConnection
	Approval Approval `json:"approval"` // of the person who wants to connect
	Until    int64    `json:"until"`    // then the device's one-time value is over
}

// Missing is the answer with 202 to GET /v1/app/sessions/{session}/approval while others are asked.
type Missing struct {
	Others int      `json:"others"` // so many have to agree
	Agreed []string `json:"agreed"` // usernames
	Until  int64    `json:"until"`
}

// AskLimited is the body of POST /v1/app/asks: somebody without the right wants access for a limited time.
type AskLimited struct {
	Device text.ID  `json:"device"` // Device.ID, also of one without a program of ours
	Kinds  []string `json:"kinds"`
	Hours  int      `json:"hours"` // 1 to 168, from the moment when somebody agrees
	Why    string   `json:"why"`   // text.CheckWhy
}

// AskedLimited is only a question, which nobody has signed. What counts is the step of whoever agrees
// (text.AccessLimited), made from what his app has shown.
type AskedLimited struct {
	ID       text.ID `json:"id"`
	Person   string  `json:"person"`
	Username string  `json:"username"`
	Asked    int64   `json:"asked"` // it waits a day
	AskLimited
}

// Alerts is GET /v1/app/alerts?after=ID, for everybody who may confirm. The app doesn't need the server's word for what
// people have signed: that stands in the steps (access.Between), and Sessions are the devices' own signed lists, with every
// critical device that somebody has opened alone and every recording that failed.
type Alerts struct {
	Alerts   []Alert          `json:"alerts"` // newest first, 90 days
	Sessions []DeviceSessions `json:"sessions"`
}

// Alert never holds a code, a key or the reason that somebody gave.
type Alert struct {
	ID       int64  `json:"id"`
	At       int64  `json:"at"`
	Kind     string `json:"kind"`
	Username string `json:"username,omitempty"` // whom it is about
	Computer string `json:"computer,omitempty"`
	Device   string `json:"device,omitempty"`
	Detail   string `json:"detail,omitempty"` // in English, for the panel and for messages
}

const (
	AlertChanged   = "access.changed"    // a change counts now: rights, keys, phones, people, devices
	AlertWaits     = "access.waits"      // a change waits for a second person, or for a second look
	AlertRefused   = "access.refused"    // somebody has said no to one, or it has lost its ground
	AlertAlone     = "critical.alone"    // somebody has opened a critical device without others
	AlertRecording = "recording.failed"  // something of a session couldn't be recorded
	AlertOlder     = "access.older"      // a device knows a newer list than this server
	AlertPhone     = "phone.pause"       // requests to a phone were refused or not answered, so there are none for a while
	AlertReset     = "phone.reset"       // a phone was added after a reset of the account at ProIdentity
	AlertBack      = "update.back"       // a new version of the agent hasn't come up or hasn't connected on a device, and the one before runs again
	AlertStopped   = "update.stopped"    // so the others don't get it, until somebody says so
	AlertAgents    = "update.agents"     // the agents that came with this server aren't genuine or complete, so it gives none out
	AlertCleared   = "recording.cleared" // recordings younger than 90 days were deleted, because space was short
	AlertFull      = "recording.full"    // there is no space for recordings, and none that could be deleted
	AlertSwitched  = "switched"          // somebody has switched remote management on
	AlertOff       = "switched.off"      // or off
	AlertOutside   = "outside.on"        // the port for computers outside is open to the internet now
	AlertPermit    = "permit.ends"       // the permit of this server ends soon, or has ended (serverid.AlertDue)
	AlertCodes     = "codes.wrong"       // somebody with the key of a person's computer has typed several wrong codes
	AlertNewCodes  = "codes.new"         // the codes of a person come from another phone, and somebody has confirmed that
	AlertNobody    = "rule.nobody"       // a rule asks for somebody's yes, and nobody is left who could give it, so the connection was refused
)

// People is GET /v1/app/people, for those who may confirm: whom the server knows. What counts is
// only what stands in the access list.
type People struct {
	People []Account `json:"people"`
	Roles  []Role    `json:"roles"`
}

type Account struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Name     string `json:"name,omitempty"`
}

type Role struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	People []string `json:"people"` // user IDs
}

// PanelDevices is GET /api/v1/remote/devices, for the panel. It has no codes and no keys:
// comparing them there would prove nothing.
type PanelDevices struct {
	Devices []PanelDevice `json:"devices"`
	Waiting []PanelDevice `json:"waiting"` // as each one calls itself, without a name
}

type PanelDevice struct {
	Name      string `json:"name,omitempty"`
	Group     string `json:"group,omitempty"`
	Through   string `json:"through,omitempty"` // the device that reaches it, if it has no program of ours. Then Address is its own
	Computer  string `json:"computer"`
	Version   string `json:"system_version"`
	Address   string `json:"address"` // where it asked from
	Asked     int64  `json:"asked"`
	Connected bool   `json:"connected"`
	LastSeen  int64  `json:"last_seen"`     // 0 = never
	Way       string `json:"way,omitempty"` // Can.Way, while it is connected
	Trouble   string `json:"trouble,omitempty"`
	Critical  int    `json:"critical,omitempty"` // so many others have to agree to each connection. 0: it isn't critical
}

// PanelRights is GET /api/v1/remote/rights: who may do what, to look at. It is changed only in the
// app, with a security key.
type PanelRights struct {
	People  []PanelPerson  `json:"people"`
	Groups  []PanelGroup   `json:"groups"`
	Limited []PanelLimited `json:"limited"`
	Rules   []PanelRule    `json:"rules"`
	// OneAdmin: whoever may change rights does so alone. Otherwise two of them.
	OneAdmin bool `json:"one_admin"`
	Codes    bool `json:"codes"` // people may confirm with the code from the phone
}

// PanelRule is a right on one device alone. Ask names those of whom one has to say yes to each connection. Empty: it needs no approval.
type PanelRule struct {
	Who    string   `json:"who"`
	Device string   `json:"device"`
	Rights string   `json:"rights"` // in English
	Ask    []string `json:"ask"`
}

// PanelLimited is an access for a limited time.
type PanelLimited struct {
	Username string `json:"username"`
	Device   string `json:"device"`
	Rights   string `json:"rights"` // in English
	Until    int64  `json:"until"`
}

type PanelPerson struct {
	Username   string `json:"username"`
	Name       string `json:"name,omitempty"`
	Keys       int    `json:"keys"`      // confirmed security keys
	Computers  int    `json:"computers"` // on which this person confirms with the code from the phone
	Waiting    int    `json:"waiting"`   // those that nobody has confirmed yet
	Phones     int    `json:"phones"`
	Manages    bool   `json:"manages"`
	Recordings bool   `json:"recordings"`
	Alone      bool   `json:"alone"` // opens critical devices without others
}

type PanelGroup struct {
	Name    string       `json:"name"`
	Devices int          `json:"devices"`
	Rights  []PanelRight `json:"rights"`
}

type PanelRight struct {
	Who   string `json:"who"`
	Use   bool   `json:"use"`
	Watch bool   `json:"watch"`
	// The screen: text.SessionScreen, text.SessionScreenView, text.RightDirect.
	Screen     bool `json:"screen"`
	ScreenView bool `json:"screen_view"`
	Direct     bool `json:"direct"`
	Web        bool `json:"web"`     // web pages of devices without a program of ours: text.SessionWeb
	Desktop    bool `json:"desktop"` // Remote Desktop and VNC: text.SessionDesktop
	// Copying files: text.AbilityCopyTo, text.AbilityCopyFrom.
	CopyTo   bool `json:"copy_to"`
	CopyFrom bool `json:"copy_from"`
}

// PanelPhones is GET /api/v1/remote/phones: whether the server's key for ProIdentity can ask phones for
// remote management. The key itself is never part of an answer.
type PanelPhones struct {
	State string `json:"state"`
}

const (
	PhonesNoKey   = "no-key"  // none is entered
	PhonesReady   = "ready"   // tried with a call that reaches no phone
	PhonesRights  = "rights"  // it lacks one of the two rights, or encrypted requests are off for it
	PhonesRefused = "refused" // ProIdentity doesn't know this key, or it is switched off
	PhonesAway    = "away"    // ProIdentity doesn't answer
)

// Join is the answer to POST /v1/app/joins and, for the panel, POST /api/v1/remote/joins.
type Join struct {
	Code string `json:"code"`           // for one device
	Line string `json:"line,omitempty"` // only for the panel. The app makes its own (JoinLine), with the main key that it knows
	// Windows is the same for a Windows PC (JoinLineWindows).
	Windows string `json:"windows,omitempty"`
	Until   int64  `json:"until"`
	// LocalOnly is as in InstallerFiles.
	LocalOnly bool `json:"local_only,omitempty"`
}

// WaitingDevice is one line of GET /v1/app/waiting. A device that stands in a change that waits stays in it, so the second
// person sees user and address, too (appside.Newcomers).
type WaitingDevice struct {
	Question text.Signed `json:"question"`      // text.QuestionJoin as the device has signed it. For OpenJoin
	Address  string      `json:"address"`       // where it asked from
	VPN      bool        `json:"vpn,omitempty"` // that lies in one of this server's own VPNs
	// NoLocal: the server has only a public address and no VPN. So all come over the internet, and the address says nothing about whose computer it is.
	NoLocal bool  `json:"no_local,omitempty"`
	Outside bool  `json:"outside,omitempty"` // it came with an installer for computers outside
	Asked   int64 `json:"asked"`
}

// DeviceAccess is GET /v1/agent/access?after=N.
type DeviceAccess struct {
	Steps []Step `json:"steps"`
	Entry Bytes  `json:"entry"` // text.AccessDevice of this device
	// Targets are the devices without a program of ours that this one reaches, and no others.
	Targets []Target `json:"targets,omitempty"`
	// Server are all addresses that the server has. Nobody reaches these through a device.
	Server []netip.Addr `json:"server,omitempty"`
	Prove  bool         `json:"prove,omitempty"`  // the server knows only an older list than N: see Proof
	Permit *text.Signed `json:"permit,omitempty"` // of the server, as in AgentServer. A new one comes with the event DoAccess
}

// Target is a device without a program of ours. Whoever reads it checks it with access.List.Target.
type Target struct {
	Entry Bytes        `json:"entry"`           // text.AccessTarget
	Found *text.Signed `json:"found,omitempty"` // text.AccessFound
}

// Proof is the body of POST /v1/agent/access: the steps to the newest list that the device knows,
// from a whole one on. Only signatures show that this server was put back to an older state. The
// device's word alone would let a hacked one block recordings and live views for everybody.
type Proof struct {
	Steps []Step `json:"steps"`
}

// AskRecording is the body of POST /v1/app/recordings/ask. The answer is Asked with
// text.ApprovalOpenRecording.
type AskRecording = OpenRecording

// ApprovedRecording is the body of POST /v1/app/recordings/open.
type ApprovedRecording struct {
	Text     Bytes    `json:"text"` // as asked
	Approval Approval `json:"approval"`
}
