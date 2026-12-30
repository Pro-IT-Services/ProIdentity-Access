package text

import (
	"encoding/hex"
	"errors"
	"strings"
)

// This file holds every label with its fields. A change of a type changes the bytes that
// are signed, so its test vector has to change in the same commit, and after the first
// release only together with the version in the label.

type (
	ID           [16]byte   // our own IDs: random, shown as 32 hexadecimal digits
	Hash         [32]byte   // SHA-256
	Fingerprint  [48]byte   // SHA-384 of the text KeyMain. Every field MainKey holds this
	Random       [32]byte   // one-time values and the like
	P256Key      [91]byte   // SubjectPublicKeyInfo
	HPKEKey      [1216]byte // X25519 and ML-KEM-768
	WireGuardKey [32]byte
)

// Pair is a public key for both kinds of signatures.
type Pair struct {
	PQ      [1952]byte // ML-DSA-65
	Classic P256Key
}

func (id ID) String() string { return hex.EncodeToString(id[:]) }

// In JSON an ID looks like everywhere else.
func (id ID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }

func (id *ID) UnmarshalText(b []byte) (err error) {
	*id, err = ParseID(string(b))
	return err
}

// ParseID reads the one accepted spelling of an ID.
func ParseID(s string) (id ID, err error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(id) || hex.EncodeToString(b) != s {
		return ID{}, errors.New("an ID has 32 hexadecimal digits in small letters")
	}
	return ID(b), nil
}

// Family "key": what a keys hash, a fingerprint or a short code is made of.

type KeyMain struct{ Keys Pair }

type KeyAgent struct {
	MainKey   Fingerprint
	Keys      Pair
	HPKE      HPKEKey
	WireGuard WireGuardKey
}

type KeyApp struct {
	MainKey Fingerprint
	Keys    Pair
}

type KeySecurityKey struct {
	Name       string // the fixed name it was registered under
	Credential []byte
	Key        P256Key
}

// KeyHalves are the public halves of somebody who holds a part of the main key.
type KeyHalves struct {
	Server        ID
	Person        string
	ApprovalKeys  []Hash
	HPKE          HPKEKey // for this part
	FirstAdminKey Hash    // key ID of the first admin's approval key
	MainKey       *Fingerprint
}

// KeyRecordings locks the first half of every recording's key (package recording).
type KeyRecordings struct {
	MainKey Fingerprint
	HPKE    HPKEKey
}

// KeyRecovery comes from the main key's secret, so whoever has the recovery file and its code opens
// every recording. The public half stands in the list of who may do what (AccessSettings).
type KeyRecovery struct {
	MainKey Fingerprint
	HPKE    HPKEKey
}

// KeyPersonal is a person's own key for what is locked for this person (package appside). Its
// private half lies locked by each of the person's security keys.
type KeyPersonal struct {
	MainKey Fingerprint
	Person  string
	HPKE    HPKEKey
}

// KeyComputer is the own key of the app on one computer (AccessComputer). Its hash is the ID of that computer.
type KeyComputer struct {
	Key  P256Key
	HPKE HPKEKey
}

// KeyNew is what two people compare before a new security key counts. It has the person's own key
// in it too: otherwise a hacked server could put its own one there, and whoever confirms the key
// would lock the recordings key for the server.
type KeyNew struct {
	Person string
	Key    Hash // key ID of the security key, or the ID of a computer (KeyComputer)
	HPKE   HPKEKey
}

// KeyTarget is a device on which no program of ours runs (AccessTarget). It has no keys, so its hash
// stands where the keys hash of another device would.
type KeyTarget struct {
	MainKey Fingerprint
	ID      ID // random. Name, address and all else may change, this never does
}

func (KeyTarget) label() string      { return "proidentity-access/key/target/v1" }
func (KeyMain) label() string        { return "proidentity-access/key/main/v1" }
func (KeyAgent) label() string       { return "proidentity-access/key/agent/v1" }
func (KeyApp) label() string         { return "proidentity-access/key/app/v1" }
func (KeySecurityKey) label() string { return "proidentity-access/key/security-key/v1" }
func (KeyHalves) label() string      { return "proidentity-access/key/halves/v1" }
func (KeyRecordings) label() string  { return "proidentity-access/key/recordings/v1" }
func (KeyRecovery) label() string    { return "proidentity-access/key/recovery/v1" }
func (KeyPersonal) label() string    { return "proidentity-access/key/personal/v1" }
func (KeyComputer) label() string    { return "proidentity-access/key/computer/v1" }
func (KeyNew) label() string         { return "proidentity-access/key/new/v1" }

// Family "lock": what something is locked for (package lock).

type LockFor struct {
	Server    ID
	Recipient Hash   // keys hash
	Item      string // which one, for example the agent or the number of the part
}

type (
	LockTunnelSecret struct{ LockFor }
	LockKeyPart      struct{ LockFor }
	LockPartHandover struct{ LockFor }
	LockBackupKey    struct{ LockFor }
	// LockRecordingHalf is for the recordings key. Item: the session.
	LockRecordingHalf struct{ LockFor }
	// LockRecordingsKey is for a viewer, for the recovery file, or an older one for the next
	// recordings key. Recipient: hash of KeyPersonal, KeyRecovery or KeyRecordings. Item: keys hash of
	// the recordings key.
	LockRecordingsKey struct{ LockFor }
	// LockPersonalKey is a person's own key for the app on one of the person's computers. Recipient: its ID. Item: keys hash of the own key.
	LockPersonalKey struct{ LockFor }
)

func (LockTunnelSecret) label() string { return "proidentity-access/lock/tunnel-secret/v1" }
func (LockKeyPart) label() string      { return "proidentity-access/lock/key-part/v1" }
func (LockPartHandover) label() string { return "proidentity-access/lock/part-handover/v1" }
func (LockBackupKey) label() string    { return "proidentity-access/lock/backup-key/v1" }
func (LockRecordingHalf) label() string {
	return "proidentity-access/lock/recording-half/v1"
}
func (LockRecordingsKey) label() string {
	return "proidentity-access/lock/recordings-key/v1"
}
func (LockPersonalKey) label() string {
	return "proidentity-access/lock/personal-key/v1"
}

// Lock is any text of the family "lock".
type Lock interface {
	Labeled
	lock()
}

func (LockFor) lock() {}

// LinkProof is what the classic key signs right after TLS (package link).
type LinkProof struct {
	Side     string // "client" or "server"
	Role     string
	Identity ID
	Own      Hash // of the own TLS certificate
	Other    Hash // of the other side's
	Unique   Random
}

// LinkHostKey is signed by the private half of a device's SSH host key. So a hacked device
// can't pass off the public host key of another server as its own.
type LinkHostKey struct {
	MainKey Fingerprint
	Agent   Hash   // keys hash
	HostKey []byte // public half, as SSH writes it
}

// LinkSeen is what a device has found at one that is reached through it, signed by its own keys. So
// the server, which passes it on, can't name another address or another certificate.
type LinkSeen struct {
	MainKey Fingerprint
	Agent   Hash // keys hash of the device that has looked
	Found
}

func (LinkProof) label() string   { return "proidentity-access/link/proof/v1" }
func (LinkHostKey) label() string { return "proidentity-access/link/host-key/v1" }
func (LinkSeen) label() string    { return "proidentity-access/link/seen/v1" }

// Family "paper": signed by the main key (package papers).

type PaperHead struct {
	MainKey Fingerprint
	Number  uint64
	Made    uint64
}

// Paper is any text of the family "paper".
type Paper interface {
	Labeled
	Head() PaperHead
}

func (h PaperHead) Head() PaperHead { return h }

// PaperKind is the purpose in the label of a paper, for example "working-keys". Whoever
// notes numbers of papers uses this name.
func PaperKind(p Paper) string { return strings.Split(p.label(), "/")[2] }

type PaperWorkingKeys struct {
	PaperHead
	PQAuthority      []byte // certificate
	ClassicAuthority []byte // certificate
	Tickets          Pair
	Settings         Pair
	Rights           Pair
	Control          ID
	Relay            ID
	Tunnel           WireGuardKey
	Scan             *Pair
	FirstList        *Hash // the list of entries that the new rights key starts with. Agents ignore it
}

type PaperRecoveryKey struct {
	PaperHead
	Method uint64
	Key    HPKEKey
}

type PaperAddress struct {
	PaperHead
	Address string
}

type PaperSuccessor struct {
	PaperHead
	Keys  Pair
	Parts []PartHolder // agents ignore them
}

type PartHolder struct {
	Part   uint64
	Holder string // a user ID or "paper"
	Halves *Hash  // of the holder's KeyHalves. Exactly a part on paper has none, whatever a user ID says
}

type PaperTest struct {
	PaperHead
	Random Random
}

func (PaperWorkingKeys) label() string { return "proidentity-access/paper/working-keys/v1" }
func (PaperRecoveryKey) label() string { return "proidentity-access/paper/recovery-key/v1" }
func (PaperAddress) label() string     { return "proidentity-access/paper/address/v1" }
func (PaperSuccessor) label() string   { return "proidentity-access/paper/successor/v1" }
func (PaperTest) label() string        { return "proidentity-access/paper/test/v1" }

// Family "question": signed by the agent, the last one by an app.

type QuestionHead struct {
	MainKey Fingerprint
	Agent   *ID
	Keys    Hash
	Random  Random
	List    uint64  // number of its newest list of working keys
	State   *Signed // the newest SettingsStateNumber it has
}

// Question is any text of an agent in the family "question".
type Question interface {
	Labeled
	Head() QuestionHead
}

func (h QuestionHead) Head() QuestionHead { return h }

type QuestionJoin struct {
	QuestionHead
	Public        Pair
	HPKE          HPKEKey
	WireGuard     WireGuardKey
	Installer     ID
	CodeProof     Hash // papers.CodeProof
	Computer      string
	System        string
	SystemVersion string
	AgentVersion  string
	Serial        *string
	Desktop       bool
	Way           string
	LostKeys      bool
	EarlierAgent  *ID
	Group         *ID     // as in its installer. Without one it came with a line for a single device
	User          *string // who is signed in there, as the computer says
	Proof         *Hash   // papers.ProofOf, if its installer has a secret in it
	Scanner       bool    // it wants to be a scanner (AccessScanner), and nothing else
}

type QuestionStatus struct {
	QuestionHead
	AgentVersion string
}

type QuestionCertificate struct{ QuestionHead }

// QuestionTunnel is asked by an accepted device that doesn't reach the private port.
type QuestionTunnel struct {
	QuestionHead
	Blocked bool // it has the settings, and nobody at the tunnel answers. So the server can say which network blocks it
	Proof   Hash // tunnel.Prove: it has the private half of its key for the tunnel
}

// QuestionVPN is asked by an accepted device that is connected with a VPN of this server: so its server opens the private port for it there,
// also if the person at it has no right to remote management.
type QuestionVPN struct {
	QuestionHead
	Address string // its own one in the VPN
}

type QuestionPapers struct {
	QuestionHead
	Newest []PaperNumber
}

type PaperNumber struct {
	Kind   string // PaperKind
	Number uint64
}

type QuestionRelayCheck struct {
	QuestionHead
	Way string
}

type QuestionUpdate struct {
	QuestionHead
	System  string
	Version string    // the one that runs
	Trying  bool      // it hasn't proven itself yet (package update)
	Lowest  string    // no version below this one runs there any more. "0.0.0": all may
	Back    *WentBack // the last time
}

// WentBack: a new version hasn't come up or hasn't connected, and the one before runs again.
type WentBack struct {
	Version string // the new one
	Why     string // package update: WhyCrashed, WhyNotConnected
	At      uint64
}

type QuestionGone struct {
	QuestionHead
	Reason string
}

type QuestionAppCertificate struct {
	MainKey      *Fingerprint
	Person       string
	Installation string
	Public       Pair
	Random       Random
}

// QuestionAppTunnel is asked by an app that has a certificate and doesn't reach the private port. Both keys are made for this one question.
type QuestionAppTunnel struct {
	MainKey      *Fingerprint
	Person       string
	Installation string
	Public       Pair // the app's own keys, as in its certificate
	HPKE         HPKEKey
	WireGuard    WireGuardKey
	Random       Random
	Proof        Hash // tunnel.Prove, as in QuestionTunnel
}

func (QuestionJoin) label() string           { return "proidentity-access/question/join/v1" }
func (QuestionStatus) label() string         { return "proidentity-access/question/status/v1" }
func (QuestionCertificate) label() string    { return "proidentity-access/question/certificate/v1" }
func (QuestionTunnel) label() string         { return "proidentity-access/question/tunnel/v1" }
func (QuestionVPN) label() string            { return "proidentity-access/question/vpn/v1" }
func (QuestionPapers) label() string         { return "proidentity-access/question/papers/v1" }
func (QuestionRelayCheck) label() string     { return "proidentity-access/question/relay-check/v1" }
func (QuestionUpdate) label() string         { return "proidentity-access/question/update/v1" }
func (QuestionGone) label() string           { return "proidentity-access/question/gone/v1" }
func (QuestionAppCertificate) label() string { return "proidentity-access/question/app-certificate/v1" }
func (QuestionAppTunnel) label() string      { return "proidentity-access/question/app-tunnel/v1" }

// Family "answer": signed by the settings key. A result without contents leaves the opt out.

type AnswerHead struct {
	MainKey Fingerprint
	Keys    Hash
	Random  Random // of the question
	Time    uint64
	State   uint64
	Result  string
}

// Answer is any text of the family "answer".
type Answer interface {
	Labeled
	Head() AnswerHead
}

func (h AnswerHead) Head() AnswerHead { return h }

type AnswerJoin struct {
	AnswerHead
	Agent    *ID
	AskAgain uint64 // seconds
}

type AnswerStatus struct {
	AnswerHead
	AskAgain   uint64
	Acceptance *Acceptance
	// Works: the relay has its ports and answers. So if a device doesn't get there, the network is the reason, or the
	// device's new version.
	Works bool
}

type Acceptance struct {
	Name      string
	Group     string
	Critical  bool
	Connector []string
	AlwaysAsk bool
}

type AnswerCertificate struct {
	AnswerHead
	Granted     *Certificates
	StateNumber *Signed // SettingsStateNumber
}

type Certificates struct {
	PQ        []byte
	Classic   []byte
	Relay     ID
	Control   ID
	Addresses []string
}

type AnswerTunnel struct {
	AnswerHead
	Tunnel *Tunnel
}

// Tunnel is all that a device needs beside its own keys (package tunnel, Give and Take). The server's public key isn't here: the main
// key has signed it (PaperWorkingKeys.Tunnel).
type Tunnel struct {
	Address string // name or address with the port
	Own     string // its inner address
	Relay   string // that of the relay, with the port
	Secret  []byte // locked with LockTunnelSecret
}

// AnswerVPN: "ok", or "unknown" if no VPN session has this address, or not one of this computer.
type AnswerVPN struct{ AnswerHead }

// AnswerHere is the first word of a server at a local address, before anything is asked there: whoever has the key of this very HTTPS
// certificate is the server. Keys is what the question had in place of an asker's: "for" (papers.HereQuery).
type AnswerHere struct {
	AnswerHead
	Certificate Hash // SHA-256 of the certificate
}

type AnswerPapers struct {
	AnswerHead
	Papers []Signed
	Permit *Signed
}

type AnswerRelayCheck struct {
	AnswerHead
	Since uint64
}

type AnswerUpdate struct {
	AnswerHead
	Offer *Offer
}

// Offer is a release of the agent (relsig.AgentRelease). Only its signatures count: whether and when it is offered is
// the word of the server.
type Offer struct {
	Release    []byte
	Signatures []byte
	Now        bool   // at the next moment without a session, whatever the hours are
	Hours      *Hours // of its group. None: at any time
}

// Hours are full hours of the day by the device's own clock: from 22 to 5. The last one doesn't count any more.
type Hours struct {
	From uint64
	To   uint64
}

type AnswerGone struct{ AnswerHead }

type AnswerAppCertificate struct {
	AnswerHead
	Granted *Certificates
}

func (AnswerJoin) label() string           { return "proidentity-access/answer/join/v1" }
func (AnswerStatus) label() string         { return "proidentity-access/answer/status/v1" }
func (AnswerCertificate) label() string    { return "proidentity-access/answer/certificate/v1" }
func (AnswerTunnel) label() string         { return "proidentity-access/answer/tunnel/v1" }
func (AnswerVPN) label() string            { return "proidentity-access/answer/vpn/v1" }
func (AnswerHere) label() string           { return "proidentity-access/answer/here/v1" }
func (AnswerPapers) label() string         { return "proidentity-access/answer/papers/v1" }
func (AnswerRelayCheck) label() string     { return "proidentity-access/answer/relay-check/v1" }
func (AnswerUpdate) label() string         { return "proidentity-access/answer/update/v1" }
func (AnswerGone) label() string           { return "proidentity-access/answer/gone/v1" }
func (AnswerAppCertificate) label() string { return "proidentity-access/answer/app-certificate/v1" }

// Family "approval": what somebody confirms (package approval). A security key signs over the
// SHA-256 of the text, a phone gets its SHA-384 as the challenge.

// OneTimeValue is the last field of every approval.
type OneTimeValue struct{ Random Random }

// Approval is any text of the family "approval".
type Approval interface {
	Labeled
	OneTime() Random
}

func (v OneTimeValue) OneTime() Random { return v.Random }

type ApprovalRegisterKey struct {
	Server   ID
	Person   string // a user ID, here and in all other approvals
	Username string
	OneTimeValue
}

type ApprovalRegisterPhone struct {
	MainKey Fingerprint
	Person  string
	OneTimeValue
}

// ApprovalConfirmKey has a credential ID for a security key, and the two IDs of ProIdentity
// for a phone.
type ApprovalConfirmKey struct {
	Server       ID
	MainKey      *Fingerprint // the first keys are confirmed before there is one
	Person       string
	Type         string // KeyTypeSecurityKey or KeyTypePhone
	Key          P256Key
	Credential   *[]byte
	User         *string
	Organisation *string
	OneTimeValue
}

const (
	KeyTypeSecurityKey = "security-key"
	KeyTypePhone       = "phone"
)

type ApprovalAcceptDevice struct {
	KeyAgent  // main key and all public keys of the agent
	Name      string
	Replaces  *Replaced
	Group     ID
	GroupName string
	Critical  bool
	Connector []string // its ranges
	AlwaysAsk bool
	Compared  bool
	OneTimeValue
}

type Replaced struct {
	Agent ID
	Name  string
}

type ApprovalAcceptDevices struct {
	MainKey   Fingerprint
	Group     ID
	GroupName string
	Devices   []NamedAgent
	OneTimeValue
}

type NamedAgent struct {
	Name string
	Keys Hash // of its KeyAgent
}

type ApprovalChange struct {
	MainKey     Fingerprint
	ID          ID
	Change      string // these four in words, as NameIn reads them. A person is `person "username"`
	For         string
	Before      string
	After       string
	Entries     []EntryChange
	FirstRights []Account // everybody who gets a first right
	OneTimeValue
}

// EntryChange has complete texts of the family "entry". A new entry has no old text, a
// removed one no new text.
type EntryChange struct {
	Kind string
	ID   string
	Old  *[]byte
	New  *[]byte
}

type Account struct {
	Username  string
	Name      *string // an account can be without these two
	Email     *string
	TwoFactor string // one of the following
}

const (
	TwoFactorOff         = "off"
	TwoFactorApp         = "authenticator app"
	TwoFactorProIdentity = "ProIdentity"
)

type ApprovalRestoreList struct {
	MainKey Fingerprint
	State   uint64 // the new state number
	Entries []EntryHash
	Differ  []EntryDiffers // those of them that aren't as in the file
	OneTimeValue
}

type EntryHash struct {
	Kind string
	ID   string
	Text Hash
}

type EntryDiffers struct {
	Kind   string
	ID     string
	Reason string
}

type ApprovalSwitchOn struct {
	Server   ID
	Accounts []AccountToConfirm
	OneTimeValue
}

type AccountToConfirm struct {
	ID string
	Account
	Admin bool
}

type ApprovalAdoptMainKey struct {
	Server      ID
	Keys        Pair
	WorkingKeys Hash // of the two papers
	RecoveryKey Hash
	Parts       []PartHolder
	OneTimeValue
}

type ApprovalOpenPart struct {
	Server  ID
	MainKey *Fingerprint
	Part    uint64
	Texts   []Hash   // of the texts to be signed
	Words   []string // what they are, as in ApprovalChange
	HPKE    HPKEKey  // of the asking app
	OneTimeValue
}

// ApprovalWithCode is what the own key of the app on a computer signs (AccessComputer), and never the text itself. So nobody passes it off as the
// signature of a security key or a phone. It says nothing about the 6-digit code: only the server has seen that.
type ApprovalWithCode struct {
	Computer Hash // its ID
	Text     Hash // SHA-256 of the text that is approved
}

// ApprovalCodes lets the 6-digit codes of a person count that come from another phone than before.
type ApprovalCodes struct {
	MainKey  Fingerprint
	Person   string
	Username string
	Codes    Hash // stands for the new second factor, as the server knows it
	OneTimeValue
}

// ApprovalRefuse is for people on hold, the only ones who need an approval key to refuse. It
// has a text of its own, because a signature under ApprovalChange or ApprovalConfirmKey is
// always a yes.
type ApprovalRefuse struct {
	Server  ID
	MainKey *Fingerprint // as in ApprovalConfirmKey
	Kind    string       // "approval-key" or "change", like the entry
	ID      string       // of this entry
	OneTimeValue
}

// ApprovalConnection opens exactly one session. Its one-time value comes from the device, which
// builds this text itself and checks it. The others who have to agree to a connection, with a critical
// device or by an AccessRule, sign the very same text: it says who connects, and whose key has signed it says the rest.
type ApprovalConnection struct {
	MainKey  Fingerprint
	Session  ID
	Agent    Hash   // keys hash of the device
	Device   string // its confirmed name
	Person   string
	Username string
	App      Hash // keys hash of the app that connects
	Computer string
	Kind     string // SessionTerminal or one of the others beside it
	Watched  *ID    // exactly with SessionWatch
	Target   *Target
	// Abilities are what the session may do beside its kind: AbilityCopyTo, AbilityCopyFrom.
	Abilities []string
	Access    uint64 // number of the newest ApprovalAccess that the app knows. A device with an older one loads it first
	Asked     uint64
	Until     uint64  // the session lasts from Asked to Until at most
	Why       *string // one line of the person, exactly if others have to agree: with a critical device or by an AccessRule (CheckWhy)
	OneTimeValue
}

// Target names a device without a program of ours. Then the session is with it, and the device of the
// approval only reaches it.
type Target struct {
	Entry Hash   // of the text of its AccessTarget, so exactly this address and these ports
	Name  string // its confirmed name
}

// ApprovalOpenRecording lets one person see one recording. With the same touch the security key
// opens the person's own key.
type ApprovalOpenRecording struct {
	MainKey  Fingerprint
	Session  ID
	Person   string
	Username string
	App      Hash // keys hash of the app that plays it
	Reason   string
	OneTimeValue
}

// ApprovalAccess is one step in who may do what (package access): somebody gets a security key,
// a device is added, a right is given or taken away. Its number and the step before take the
// place of a one-time value, so it counts at exactly one place, on every device, also years
// later. The main key signs only whole lists, everybody else only changes.
//
// Whatever restricts somebody gets a field of its own here, never a further word in a list of words:
// a device that doesn't know the field refuses the whole step, and a word it would leave out.
type ApprovalAccess struct {
	MainKey  Fingerprint
	Server   ID
	Number   uint64
	Previous *Hash // of the text of the step before. Without it this is the whole list
	Made     uint64
	Settings *AccessSettings
	People   []AccessPerson // new ones, and complete ones in place of the present
	Roles    []AccessRole
	Groups   []AccessGroup
	Grants   []AccessGrant
	Limited  []AccessLimited
	Devices  []AccessDeviceHash
	Critical []AccessCritical
	Scanners []AccessScanner
	Gone     []string // names as in package access: "person:<id>", "device:<keys hash>" ...
	// Waits: nothing of this counts before enough others have agreed to it, each with a step of his own.
	Waits  bool
	Answer *AccessAnswer // to a change that waits. Then nothing else stands in the step
}

// AccessAnswer is what somebody says to a change that waits. One no is enough: it is gone then.
type AccessAnswer struct {
	Number uint64 // of the step that waits
	Yes    bool
}

func (ApprovalAccess) OneTime() Random { return Random{} }

type AccessSettings struct {
	Phones     bool    // answers of phones count too
	Recordings HPKEKey // locks the first half of every recording's key, as in KeyRecordings
	Recovery   HPKEKey // as in KeyRecovery. Only the main key sets it
	Quiet      bool    // nobody is told that somebody watches live. The company answers for it
	Address    *string // where the devices ask from now on, https://... Without it: as in their installer
	// OneAdmin: whoever may confirm changes does so alone. Otherwise whatever gives something needs two people. Then there is no critical device.
	OneAdmin bool
	// Codes: people may confirm with the 6-digit code from the phone, without a security key (AccessPerson.Computers).
	Codes bool
	// Checked: no copied file counts as arrived before a scanner has looked at it. On as long as there is a scanner, and taking the
	// last one away doesn't switch it off: then nothing is copied, until as many people as for a critical device agree to that.
	Checked bool
}

type AccessPerson struct {
	ID         string
	Username   string
	Name       *string // an account can be without one
	Keys       []AccessKey
	Phones     []AccessPhone
	HPKE       *HPKEKey // as in KeyPersonal. Without it nothing can be locked for this person
	Manages    bool     // may confirm steps, and agree to connections of others with critical devices
	Recordings bool     // sees recordings
	Alone      bool     // opens critical devices without others. Everybody who manages hears of it
	// Computers on which this person confirms with the 6-digit code, only as long as AccessSettings.Codes says so. For critical devices they
	// don't count.
	Computers []AccessComputer
}

// AccessComputer is the own key of the app on one computer of a person. The server lets nothing through that it has signed without a
// fresh code from the person's phone. Devices check only the signature.
type AccessComputer struct {
	Name string // of the computer, as it calls itself
	Key  P256Key
	HPKE HPKEKey // the person's own key is locked for it
}

// AccessKey is a security key with its complete registration, so whoever relies on it checks the
// maker's proof itself (package attest).
type AccessKey struct {
	Credential   []byte
	Key          P256Key
	Registration []byte // text of ApprovalRegisterKey
	Object       []byte // what the key has sent
}

type AccessPhone struct {
	User         string // the person's ID at ProIdentity
	Organisation string
	Key          P256Key
	Compared     bool // whoever confirmed it has compared its code. Otherwise it works all the same, and stands there with this mark
}

// AccessRole is a role of the server with those members that somebody has confirmed.
type AccessRole struct {
	ID     string
	Name   string
	People []string // user IDs
}

type AccessGroup struct {
	ID   ID
	Name string
	// Unscanned: files that no scanner could check may be copied, too, with a note. A threat never. Without any scanner it is only
	// needed for the critical devices of this group.
	Unscanned bool
}

// AccessGrant is what somebody may do on the devices of a group. Without kinds: nothing any more.
type AccessGrant struct {
	Who   string // "person:<id>" or "role:<id>"
	Group ID
	Kinds []string // SessionTerminal and the others beside it. What a device doesn't know, it ignores
}

// AccessLimited is what one person may do on one device until a moment that is never further away than
// seven days. Without kinds: nothing any more.
type AccessLimited struct {
	Person string // user ID
	Device Hash   // as Keys in AccessDeviceHash
	Kinds  []string
	Until  uint64
}

// AccessRule is a right on one machine alone, also on one without a program of ours: what somebody may do there, and whether each connection needs
// the yes of one of these people. In the list it is one word in the Kinds of an AccessGrant, for a group of its own in which no machine ever
// is (access.Rule). So programs from before 0.8.1 read every step as before, and nobody gets anything there by a word that they don't know. What
// a rule asks for lies in the same word as what it gives, so nobody can read the one without the other.
type AccessRule struct {
	Kinds []string // as in AccessGrant
	Ask   bool     // each connection needs the yes of one of Yes
	Yes   []string // "person:<id>" or "role:<id>", exactly with Ask
}

// AccessCritical is a critical device: nobody connects to it before Others people beside him have
// agreed. 0 takes the mark away.
type AccessCritical struct {
	Device Hash // as Keys in AccessDeviceHash
	// Through is the same of the device with a program of ours that lets people in: itself, or the one in between. So
	// that one notices when a server hides a critical device behind it.
	Through Hash
	Others  uint64
}

// AccessScanner is a device that checks files for everybody and does nothing else: nobody has a session with it. All its keys stand here,
// so whoever has the list checks its results without asking the server.
type AccessScanner struct{ KeyAgent }

// AccessDeviceHash stands for an AccessDevice or an AccessTarget. So a device doesn't learn from the
// list which others there are.
type AccessDeviceHash struct {
	Keys  Hash // keys hash, or the hash of a KeyTarget
	Entry Hash // of the text of its AccessDevice or AccessTarget
}

// AccessDevice is what somebody has confirmed about a device.
type AccessDevice struct {
	KeyAgent
	Name  string
	Group ID
	// Compared: whoever has added it has compared its short code. Without that, somebody who controls the server could
	// have put a device of his own there, so nobody types a password on it, and it can't be a critical one.
	Compared bool
	// Installer: nobody had to compare it, because the app of whoever has added it has checked its proof (QuestionJoin.Proof): it came with
	// this installer, whose secret that app has made. Whoever confirms the step sees that.
	Installer *ID
}

// AccessTarget is a device on which no program of ours runs: a switch, a printer, a camera. Another
// device reaches it, and only at what stands here.
type AccessTarget struct {
	MainKey Fingerprint
	ID      ID
	Name    string
	Group   ID
	Through Hash     // keys hash of the device that reaches it
	Address string   // an IP address or a name, as the person has typed it
	Web     []uint64 // ports where it may have a page
	SSH     uint64   // the same for SSH. 0: none
	RDP     uint64   // for Remote Desktop
	VNC     uint64
	// Finder signs exactly one AccessFound. The app makes this key for that and throws it away. So one
	// touch is enough, and still what was found is as fixed as if it stood here.
	Finder Pair
}

// AccessFound is what was there when the device was added. From then on only this counts. It is signed
// by the Finder of its entry. So somebody has seen it, but the app that signs it may be hacked: it may leave
// something out of what the device in between has found, and change nothing.
type AccessFound struct {
	Found
	Seen Signed // LinkSeen, in which the device in between looks for its own signature
}

// Found is what a device has found at the address of an AccessTarget.
type Found struct {
	Entry   Hash   // of the text of the AccessTarget
	Address string // the IP address. A name isn't looked up again
	Web     []FoundWeb
	SSH     *FoundSSH
	RDP     *FoundRDP
	VNC     bool // it answers. It has nothing by which it could be known again
}

type FoundWeb struct {
	Port        uint64
	Certificate *Hash // SHA-256 of the certificate. Without it the page isn't encrypted
	Old         bool  // it knows only old encryption, and the person has allowed that
}

type FoundSSH struct {
	HostKey []byte // as SSH writes it
	Old     bool   // the same
}

// FoundRDP is a Remote Desktop that asks for user and password before anything else (NLA). No other counts.
type FoundRDP struct {
	Certificate Hash // SHA-256 of the certificate
}

func (AccessDevice) label() string { return "proidentity-access/access/device/v1" }
func (AccessTarget) label() string { return "proidentity-access/access/target/v1" }
func (AccessFound) label() string  { return "proidentity-access/access/found/v1" }
func (AccessRule) label() string   { return "proidentity-access/access/rule/v1" }

func (ApprovalConnection) label() string    { return "proidentity-access/approval/connection/v1" }
func (ApprovalOpenRecording) label() string { return "proidentity-access/approval/open-recording/v1" }
func (ApprovalAccess) label() string        { return "proidentity-access/approval/access/v1" }
func (ApprovalWithCode) label() string      { return "proidentity-access/approval/with-code/v1" }
func (ApprovalCodes) label() string         { return "proidentity-access/approval/codes/v1" }
func (ApprovalRegisterKey) label() string   { return "proidentity-access/approval/register-key/v1" }
func (ApprovalRegisterPhone) label() string { return "proidentity-access/approval/register-phone/v1" }
func (ApprovalConfirmKey) label() string    { return "proidentity-access/approval/confirm-key/v1" }
func (ApprovalAcceptDevice) label() string  { return "proidentity-access/approval/accept-device/v1" }
func (ApprovalAcceptDevices) label() string { return "proidentity-access/approval/accept-devices/v1" }
func (ApprovalChange) label() string        { return "proidentity-access/approval/change/v1" }
func (ApprovalRestoreList) label() string   { return "proidentity-access/approval/restore-list/v1" }
func (ApprovalSwitchOn) label() string      { return "proidentity-access/approval/switch-on/v1" }
func (ApprovalAdoptMainKey) label() string  { return "proidentity-access/approval/adopt-main-key/v1" }
func (ApprovalOpenPart) label() string      { return "proidentity-access/approval/open-part/v1" }
func (ApprovalRefuse) label() string        { return "proidentity-access/approval/refuse/v1" }

// Family "secret": what a security key calculates its recording secret from, and what the
// secret is used for (package approval).

type SecretSalt struct{ Random Random } // new for everything that is locked

type SecretLock struct{ Key Hash } // key ID

func (SecretSalt) label() string { return "proidentity-access/secret/salt/v1" }
func (SecretLock) label() string { return "proidentity-access/secret/lock/v1" }

// Signed by the ticket key.

type TicketLineTest struct {
	MainKey    Fingerprint
	List       uint64
	State      uint64
	Session    ID
	AgentValue Random
	Agent      ID
	AgentKeys  Hash
	App        ID
	AppKeys    Hash
	Made       uint64
}

// TicketSession opens one session, together with the approval of its person: the device builds
// ApprovalConnection from these fields. Consent and abilities get their fields together with the
// code that checks them.
type TicketSession struct {
	MainKey    Fingerprint
	List       uint64
	State      uint64
	Session    ID
	AgentValue Random
	Agent      ID
	AgentKeys  Hash
	Device     string // its confirmed name
	App        ID
	AppKeys    Hash
	Computer   string // the app's
	Person     string
	Username   string
	Kind       string   // SessionTerminal or one of the others beside it
	Watched    *ID      // the session to watch, exactly with SessionWatch
	For        *ID      // the session whose files are checked, exactly with SessionScan
	Target     *Target  // as in ApprovalConnection
	Abilities  []string // as in ApprovalConnection
	Access     uint64   // as in ApprovalConnection
	Asked      uint64
	Made       uint64  // when it was signed, after the approval
	Until      uint64  // the session ends then at the latest
	Why        *string // as in ApprovalConnection
}

const (
	SessionTerminal   = "terminal"
	SessionWatch      = "watch"       // a running one, live
	SessionScreen     = "screen"      // sees and controls the screen
	SessionScreenView = "screen-view" // only sees it. Whoever may control may that, too
	SessionWeb        = "web"         // the web page of a Target
	// SessionDesktop is Remote Desktop (RDP): a desktop of one's own on a Windows Server with our agent, or on a
	// Target. As a right it is for VNC, too.
	SessionDesktop = "desktop"
	SessionVNC     = "vnc" // the screen of a Target that has nothing better
	// SessionScan is one copy that a scanner checks (package scan). It is never a right, and nobody approves it: the session that it
	// belongs to was approved, and it opens nothing (access.Door.OpenScan).
	SessionScan = "scan"

	// RightDirect is no kind of session. It stands beside one of the two in an AccessGrant: the
	// person at the device isn't asked, but reads who it is and has the bar.
	RightDirect = "screen-direct"

	// Abilities are rights beside a kind, too, in an AccessGrant. Unlike RightDirect they stand in
	// the approval of each session, so nothing is copied that nobody has approved (package files).
	AbilityCopyTo   = "copy-to"   // files to the device, and changing its folders
	AbilityCopyFrom = "copy-from" // files from the device
)

func (TicketLineTest) label() string { return "proidentity-access/ticket/line-test/v1" }
func (TicketSession) label() string  { return "proidentity-access/ticket/session/v1" }

// Family "recording" (package recording).

// RecordingViewers says for whom a recording is locked: for everybody who has the recordings key.
// It comes from the signed access list (access.List.ForRecording) and is never a text by itself.
type RecordingViewers struct {
	MainKey Fingerprint
	Server  ID
	Key     HPKEKey // the recordings key
}

// RecordingPiece is signed by the device. The encrypted contents lie beside it.
type RecordingPiece struct {
	MainKey  Fingerprint
	Session  ID
	Number   uint64          // 0, 1, 2 ...
	Time     uint64          // milliseconds, end of the piece
	Previous *Hash           // of the text of the piece before. Only the first one has none
	Contents Hash            // of the encrypted contents
	Start    *RecordingStart // exactly in the first one
	Begins   bool            // it begins with a whole picture, or with the size of the terminal: playing can begin here
	End      bool            // nothing comes after it
}

type RecordingStart struct {
	Ticket Signed // TicketSession: who, on which device, from which computer
	Key    Hash   // keys hash of the recordings key
	Half   []byte // the first half, locked with LockRecordingHalf
	Check  Hash   // ties the recording to one key. AES-GCM alone doesn't
}

// RecordingSessions are all sessions of a device in the last 90 days, signed by it. So a recording
// that the server doesn't have is noticed, and so is an alert that it keeps to itself.
type RecordingSessions struct {
	MainKey Fingerprint
	Agent   ID
	Made    uint64    // when: so everybody sees how old it is
	Number  uint64    // only goes up, also if the clock was put back or somebody has many lists signed: so no older one takes the place of a newer one
	Version string    // of the agent that runs. So nobody can hide that a device gets no updates
	Back    *WentBack // as in QuestionUpdate
	// Access is the number of the newest list of who may do what that it knows, and Step the hash of the step that has made it. So
	// nobody can hide one from an app or from the device, nor show another one with the same number.
	Access   uint64
	Step     Hash
	Sessions []RecordedSession
}

type RecordedSession struct {
	Session ID
	Began   uint64
	Ended   uint64  // 0: it runs, or the device lost its power
	Alone   *string // user ID of whoever has opened this critical device without others (AccessPerson.Alone)
	Failed  bool    // something of it couldn't be recorded
	Threat  *string // the name of the last threat that a scanner has found in its files
}

// RecordingSeen says of the same sessions whether anybody could see something in one, or has done something. What isn't in
// here counts as seen: the session still runs, the device lost its power, or its program is older. It is a text of its own,
// because an app of 0.8.0 takes no other form of RecordingSessions.
type RecordingSeen struct {
	MainKey  Fingerprint
	Agent    ID
	Made     uint64
	Sessions []SeenSession
}

type SeenSession struct {
	Session ID
	At      uint64  // when that was, for the first time. 0: never, and the session has ended
	Why     *string // why it has ended then, as in terminal.Ended. With reach.ByApp before it only the app says so
}

func (RecordingPiece) label() string    { return "proidentity-access/recording/piece/v1" }
func (RecordingSessions) label() string { return "proidentity-access/recording/sessions/v1" }
func (RecordingSeen) label() string     { return "proidentity-access/recording/seen/v1" }

// Family "scan": signed by a scanner's own keys (package scan).

// ScanResults says what has come of checking some files of one copy. Only whoever has made Copy can use it, and only for that one copy.
type ScanResults struct {
	MainKey    Fingerprint
	Scanner    Hash   // keys hash
	Copy       Random // made by the receiver, new for each copy
	Time       uint64 // only for the log
	Signatures uint64 // when the newest signatures were made, as ClamAV's makers have signed it
	Files      []ScannedFile
}

type ScannedFile struct {
	Sum    Hash // SHA-256 of what is in it. Never a name
	Size   uint64
	Result string  // package scan: Clean, Threat, Unchecked
	Word   *string // the name of the threat, or one of package scan's words for why it couldn't be checked
}

// ScanReport is what a scanner says about itself, every hour and after each threat. So our server can neither hide a threat nor that
// the signatures are old, only that it says nothing.
type ScanReport struct {
	MainKey    Fingerprint
	Scanner    Hash
	Number     uint64 // only goes up
	Made       uint64
	Works      bool    // the proof was right, and the signatures are new enough
	Why        *string // otherwise one of package scan's words
	Signatures uint64
	Engine     string  // version of ClamAV
	Newer      *string // there has been this one for a month
	Threats    []ScanThreat
}

// ScanThreat is one of the last 100. Who it was stands in the ticket. The name of the file, nobody has told the scanner.
type ScanThreat struct {
	Number   uint64 // 1, 2, 3 ...
	Time     uint64
	Session  ID // TicketSession.For
	Username string
	Threat   string
}

func (ScanResults) label() string { return "proidentity-access/scan/results/v1" }
func (ScanReport) label() string  { return "proidentity-access/scan/report/v1" }

// Signed by the settings key.

type SettingsFile struct {
	MainKey    Fingerprint
	Installer  ID
	Made       uint64
	Until      uint64
	ServerName string
	Address    string
	Way        string
	System     string
	Connector  []string
	JoinCode   string
}

type SettingsStateNumber struct {
	MainKey Fingerprint
	List    uint64
	State   uint64
}

func (SettingsFile) label() string        { return "proidentity-access/settings/file/v1" }
func (SettingsStateNumber) label() string { return "proidentity-access/settings/state-number/v1" }

// Family "permit": who has a permit (package serverid). Signed by the permit key of the makers of ProIdentity Access.

// PermitServer is for one installation. With it nobody is warned of this server, and installers and agents also go to the domain with
// everything below it. To an IP address they go without one, too.
type PermitServer struct {
	Number       uint64
	Kind         string // "free"
	Organisation string
	Domain       *string // example.com, in small letters, foreign ones as xn--. None: the server has only an IP address
	MainKey      Fingerprint
	List         uint64 // number of its newest list of working keys
	From         uint64
	Until        uint64
}

func (PermitServer) label() string { return "proidentity-access/permit/server/v1" }
