// Package files copies files between the app and a device, in both directions and always in the
// same way: the file view of a Linux server, the clipboard and drag and drop with a Windows PC.
// It is the language, and the side of the app and of the device
// (docs/internal/first-terminal.md, stage 5; rules, section 16).
//
//	app      -> device    Look          the folder that the person opens (Linux)
//	device   -> app       Folder        what is in it
//	app      -> device    Change        new folder, rename, delete (Linux)
//	device   -> app       Changed
//
//	app      -> device    Put           copy to the device. The device answers with Go
//	app      -> device    Get           copy from the device. It answers with Offer, and the app with Go
//	sender   -> receiver  File          the next file or folder
//	receiver -> sender    Have          how much of a large one is there already
//	sender   -> receiver  Data, Sent    what is in it, and its SHA-256
//	receiver -> sender    Got           so much has come
//	app      -> device    Checked       what a scanner has said about files of this copy
//	either   -> other     End           from the sender: that was all. From the receiver: it stands at its place
//
// Nothing begins without the app. Whoever receives believes nothing: not the names, not the sizes,
// not the number of files. What arrives lies in a hidden folder under a name of our own, and gets
// its real name only when all of it is there. A session has one copy at a time.
//
// The types stand in package link. Bodies are the fields below as SSH writes them.
package files

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/link"
	"proidentity/remote/text"
)

const (
	MaxData  = 64 << 10 // in one message
	MaxFiles = 10000    // and folders, in one copy
	maxBytes = 1 << 50  // in one copy: more than anybody copies, and no nonsense in a recording
	MaxNames = 1000     // that the person has chosen at once
	MaxShown = 10000    // entries of a folder that somebody looks at
	MaxPath  = 4096     // bytes of a path on a Linux server
	maxPart  = 64 << 10 // of one Folder
	// Paths within a copy.
	maxInner  = 1000
	maxChosen = 512 << 10 // of Pack
	maxDepth  = 32
	// A file from this size on goes on where it broke off. A smaller one comes again.
	largeFile = 1 << 20
)

// Look asks for a folder. An empty path is the person's own one.
type Look struct {
	ID   uint32 // 1, 2, 3 ...
	Path string // absolute
}

// Folder is a part of the answer. More: another one follows.
type Folder struct {
	ID      uint32
	Path    string // as the server writes it
	More    bool
	Why     string // not empty: it can't be shown
	Entries []byte // Entry, one behind the other
}

// Entry is one line of a folder. Name comes from the device and can be anything: show it escaped,
// and mark one that CheckName refuses. It can't be copied.
type Entry struct {
	Name string
	Kind uint32
	Size uint64
	Time uint64 // Unix seconds
	Mode uint32 // as chmod writes it
}

const (
	AFile = 1 + iota
	AFolder
	ALink
	SomethingElse
)

// Change does one thing in the folder Path. Name is the new name, for a new folder and for renaming.
// Deleting takes a folder with all that is in it, and of a link only the link. On Windows Delete puts it into the recycle bin, and where there
// is none it does nothing (WhyNoBin).
type Change struct {
	ID   uint32
	Do   uint32
	Path string // absolute: where the new folder comes, or what is renamed or deleted
	Name string
}

const (
	NewFolder = 1 + iota
	Rename
	Delete
	DeleteForGood // only on Windows
)

type Changed struct {
	ID  uint32
	Why string // empty: done
}

// Put copies to the device.
type Put struct {
	Number uint32  // of the copy in this session: 1, 2, 3 ...
	Key    text.ID // random. The same one goes on where a copy broke off, also in another session
	Where  string  // the folder on a Linux server. Empty on Windows: Ctrl+V there
	Names  []byte  // Pack: the files and folders that the person has chosen
	Files  uint32  // with everything in the folders, and the folders themselves
	Bytes  uint64
	// Replace are the files there that the person has seen in the question and that may go: Pack. No others.
	Replace []byte
	// Drop: on Windows, first a click at this place and then Ctrl+V.
	Drop    bool
	Monitor uint32
	X, Y    uint32
}

// Get copies from the device.
type Get struct {
	Number uint32
	Key    text.ID
	Paths  []byte // Pack: absolute paths on a Linux server. Empty on Windows: what lies in the clipboard
}

// Offer says what would come. The app looks for space and may ask the person.
type Offer struct {
	Number uint32
	Names  []byte // Pack
	Files  uint32
	Bytes  uint64
	Left   uint32 // so many are left out: links, and names that CheckName refuses
}

// Go says that the receiver is ready. Copy is the receiver's random value for results of a scanner (scan.Begin), new for each copy. Without any: nothing is checked here
// (scan.Free), and the sender doesn't look for a scanner.
type Go struct {
	Number uint32
	Copy   []byte // 32 bytes, or none
}

// Checked are results of a scanner, signed for exactly this copy (scan.Pack). The app passes them on to the device, which opens them
// itself (scan.Copy.Take): for Put before anything gets its name, for Get to note them.
type Checked struct {
	Number  uint32
	Results []byte // empty: no more come
}

// File announces the next one. A folder comes before what is in it.
type File struct {
	Number uint32
	Path   string // names with / between them. The first one stands in Names
	Folder bool
	Size   uint64
	Time   uint64
}

// Have answers a File of at least 1 MB: so many bytes are there from an earlier try, with this SHA-256.
type Have struct {
	Number uint32
	Bytes  uint64
	Sum    [32]byte
}

// Data begins at 0, or where Have says.
type Data struct {
	Number uint32
	At     uint64 // place in the file
	Bytes  []byte
}

type Sent struct {
	Number uint32
	Sum    [32]byte // of the whole file
}

type Got struct {
	Number uint32
	Count  uint64 // as window counts
}

type End struct {
	Number uint32
	Why    string // one of the words below. Empty: all is well
	Detail string // English, for support, or the name that it is about. It may come from the device: show it escaped. Without Why: Pasted or Ready
}

// What has become of files at a PC.
const (
	Pasted = "pasted" // Ctrl+V was pressed for them
	Ready  = "ready"  // they lie in the clipboard. Meanwhile somebody has gone on working there, so nothing was pressed
	Some   = "some"   // only in a Remote Desktop: pasted, but some were left out there
)

// Stop is why a copy, a look or a change has come to nothing.
type Stop struct{ Why, Detail string }

func (s *Stop) Error() string { return fmt.Sprintf("files: %s, %q", s.Why, s.Detail) }

const (
	WhyCancelled   = "cancelled" // by one of the two people
	WhyBroken      = "broken"    // the line. It can go on in the next session
	WhyPaused      = "paused"    // Pause, or a locked screen. It can go on
	WhyExists      = "exists"    // something has this name already. Detail is the name. It can go on with this name in Replace
	WhyName        = "name"      // a name that isn't allowed. Detail is the name
	WhyChanged     = "changed"   // the file was changed while it was copied
	WhyOther       = "other"     // the other side sends something else than it has announced
	WhyFull        = "full"      // not enough space
	WhyTooMany     = "too-many"  // files
	WhyNoMark      = "no-mark"   // files there can't be marked as coming from the internet
	WhyNothing     = "nothing"   // no files in the clipboard
	WhyLate        = "late"      // the PC hasn't said soon enough what was copied there
	WhyNotFound    = "not-found"
	WhyDenied      = "denied"       // the account there may not do that. Detail is the name, if it is about one file
	WhyInUse       = "in-use"       // another program has the file open. Detail is the name
	WhyShared      = "shared"       // somebody else can change this folder, too, so nothing is deleted, renamed or replaced there
	WhyNobody      = "nobody"       // is signed in at the PC
	WhyNoSFTP      = "no-sftp"      // the SSH server has none
	WhyNoRecording = "no-recording" // it can't be noted, so it doesn't happen
	WhyRefused     = "refused"      // Windows doesn't give out a file, in Remote Desktop, and never says why. Detail is the name
	WhyCut         = "cut"          // the line, in Remote Desktop. There nothing goes on
	WhyThreat      = "threat"       // a scanner has found one in the file Detail. It is deleted
	WhyUnchecked   = "unchecked"    // no scanner could check the file Detail, and here only checked ones count
	WhyNoBin       = "no-bin"       // there is no recycle bin for it, so nothing was deleted. The app asks once more (DeleteForGood)
	WhyNotTaken    = "not-taken"    // Windows hasn't taken what was offered, in Remote Desktop
	WhyError       = "error"
)

var words = map[string]bool{WhyCancelled: true, WhyBroken: true, WhyPaused: true, WhyExists: true, WhyName: true, WhyChanged: true, WhyOther: true, WhyFull: true, WhyTooMany: true, WhyNoMark: true,
	WhyNothing: true, WhyLate: true, WhyNotFound: true, WhyDenied: true, WhyInUse: true, WhyShared: true, WhyNobody: true, WhyNoSFTP: true, WhyNoRecording: true, WhyRefused: true, WhyCut: true, WhyNotTaken: true,
	WhyThreat: true, WhyUnchecked: true, WhyNoBin: true}

// heard is what the other side says. Its word stands in our log, so it is one of ours, and what it says
// with it is no longer than a path.
func heard(why, detail string) *Stop {
	if !words[why] {
		why = WhyError
	}
	return &Stop{why, strings.ToValidUTF8(detail[:min(len(detail), maxInner)], "")}
}

// goesOn: what has come so far stays where it is.
func goesOn(err error) bool {
	s, ok := errors.AsType[*Stop](err)
	return ok && (s.Why == WhyBroken || s.Why == WhyPaused || s.Why == WhyExists)
}

// Fact is what a device notes about each file before it goes on: in the recording (the body of
// recording.File), in its own log, and in the bar. Never what is in the file.
type Fact struct {
	Do   string // To, From, "folder", "rename", "delete", "bin", "checked"
	Path string // on the device: absolute on Linux, within the copy on Windows
	Name string // the new one, with "rename"
	Size uint64
	Over bool     // the second one about this file. The first one comes before its first byte
	Came uint64   // with Over: so many bytes of it have come to the other side, also if it was broken off
	Sum  [32]byte // SHA-256, when all of it has come
	// With Do "checked", a line of its own about a file that has come: scan.Verdict. What the app alone says, and no scanner has signed, is
	// "unchecked" with scan.WhyNoScanner.
	Result, Word string
	Why          string // with Over: why it hasn't
}

const (
	To       = "to" // the device
	From     = "from"
	Checking = "checked"
)

func ReadFact(b []byte) (Fact, error) { return read[Fact](b) }

func (f Fact) Bytes() []byte { return ssh.Marshal(f) }

// Heard is one that an app has said: its word is one of ours.
func (f Fact) Heard() Fact {
	if f.Why != "" {
		f.Why = heard(f.Why, "").Why
	}
	return f
}

func read[T any](b []byte) (v T, err error) {
	if err = ssh.Unmarshal(b, &v); err != nil {
		err = fmt.Errorf("files: malformed message: %w", err)
	}
	return v, err
}

// number is what every message about a copy begins with.
func number(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

// Pack writes a list of names or paths, each with its length before it.
func Pack(list []string) (b []byte) {
	for _, s := range list {
		b = append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...)
	}
	return b
}

func Unpack(b []byte) (list []string, err error) {
	for len(b) > 0 {
		if len(b) < 4 || uint64(binary.BigEndian.Uint32(b)) > uint64(len(b)-4) || len(list) == MaxNames {
			return nil, errors.New("files: malformed list")
		}
		n := binary.BigEndian.Uint32(b)
		list, b = append(list, string(b[4:4+n])), b[4+n:]
	}
	return list, nil
}

// These act as soon as a folder is opened, or lead somewhere else.
var linkKinds = map[string]bool{
	".lnk": true, ".url": true, ".scf": true, ".pif": true, ".library-ms": true, ".searchconnector-ms": true, ".search-ms": true, ".website": true,
	".appref-ms": true, ".settingcontent-ms": true, ".desktop": true, ".webloc": true, ".inetloc": true, ".fileloc": true, ".ftploc": true, ".afploc": true,
}

var windowsDevices = map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true, "CONIN$": true, "CONOUT$": true, "CLOCK$": true}

// isDevice says whether Windows takes this name for a device, whatever ending it has.
func isDevice(name string) bool {
	base, _, _ := strings.Cut(strings.ToUpper(name), ".")
	base = strings.TrimRight(base, " \u00a0")
	port := []rune(base)
	return windowsDevices[base] || len(port) == 4 && (string(port[:3]) == "COM" || string(port[:3]) == "LPT") && strings.ContainsRune("0123456789¹²³", port[3])
}

// macsOwn begins the name of a second file, in which macOS keeps the mark of the first one where a disk has no place
// for it (exFAT).
const macsOwn = "._"

// CheckName is for the name of a file or folder, on both sides and for every system: what is made
// on Linux may end on Windows. A name is refused and never repaired (rules, section 16).
func CheckName(n string) error {
	no := &Stop{WhyName, n}
	if n == "" || n == "." || n == ".." || !utf8.ValidString(n) || len(n) > 250 || len(utf16.Encode([]rune(n))) > 250 {
		return no
	}
	spaces := 0
	for i, r := range n {
		space := r == ' ' || r == 0xa0
		if spaces++; !space {
			spaces = 0
		}
		if strings.ContainsRune(`/\:*?"<>|`, r) || text.Hidden(r) && !space || spaces > 3 || i == 0 && (space || r == '-') {
			return no
		}
	}
	if last := n[len(n)-1]; last == '.' || last == ' ' || strings.HasSuffix(n, "\u00a0") {
		return no
	}
	if isDevice(n) {
		return no
	}
	if l := strings.ToLower(n); linkKinds[path.Ext(l)] || l == "desktop.ini" || l == "autorun.inf" || strings.HasPrefix(n, macsOwn) {
		return no
	}
	// Explorer hides such an ending, and opens what Windows knows under this identifier.
	if e := path.Ext(n); len(e) == len(".{20D04FE0-3AEA-1069-A2D8-08002B30309D}") && e[1] == '{' && strings.HasSuffix(e, "}") {
		return no
	}
	return nil
}

// CheckInner is for a path within a copy.
func CheckInner(p string) error {
	names := strings.Split(p, "/")
	if len(p) > maxInner || len(names) > maxDepth {
		return &Stop{WhyName, p}
	}
	for _, n := range names {
		if err := CheckName(n); err != nil {
			return err
		}
	}
	return nil
}

// CheckThere is for a path on a Linux server, whose names may be anything.
func CheckThere(p string) error {
	if len(p) > MaxPath || !path.IsAbs(p) || path.Clean(p) != p || strings.ContainsRune(p, 0) {
		return errors.New("files: this isn't a path")
	}
	return nil
}

// same is equal for two names that a computer may take for one, or a person for the same.
func same(name string) string {
	return text.NFC(strings.Map(func(r rune) rune { return unicode.ToLower(unicode.ToUpper(r)) }, text.NFC(name)))
}

// Send is link.Messages.Send.
type Send func(link.Type, []byte) error

func (s Send) say(t link.Type, v any) error { return s.bytes(t, ssh.Marshal(v)) }

func (s Send) bytes(t link.Type, b []byte) error {
	if err := s(t, b); err != nil {
		return &Stop{WhyBroken, err.Error()}
	}
	return nil
}
