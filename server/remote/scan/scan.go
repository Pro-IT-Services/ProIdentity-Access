// Package scan has files checked for threats before they count as arrived (docs/internal/first-terminal.md,
// "The scanner"). It is the language between an app and a scanner, and the rules about results for all who
// rely on one: app, device and scanner.
//
//	app     -> scanner   Begin         the receiver's random value for this copy. One link is for one copy
//	app     -> scanner   File, Data, Sent
//	scanner -> app       State         it waits for a place, takes more, checks, or needs a password
//	app     -> scanner   Password      or none
//	scanner -> app       Results       signed. Both ends of the copy open them themselves (Copy.Take)
//
// Nothing here has the name of a file. The types stand in package link, bodies are the fields below as SSH
// writes them.
package scan

import (
	"errors"
	"fmt"
	"unicode"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/link"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Limits for one file, with everything in it. What is above one of them couldn't be checked.
const (
	MaxFile   = 2000 << 20 // ClamAV reads no larger one reliably
	MaxParts  = 4000 << 20 // all that comes out of it
	MaxCount  = 50000      // parts
	MaxDepth  = 16         // archives in archives
	MaxTries  = 3          // passwords
	MaxSecret = 512        // bytes of a password
	MaxData   = 64 << 10   // in one message
	// MaxResults files stand in one signed text at most.
	MaxResults = 400
	maxWord    = 100
)

// Begin is the first message, once.
type Begin struct {
	Copy text.Random // made by the receiver (files.Go, reach)
}

// File announces the next one. With Sum, which the app knows if it has the file already, the app may stop in the middle of it, because another
// file with the same content has got its result meanwhile. Otherwise Sum is empty.
type File struct {
	Number uint32 // 1, 2, 3 ... on this link
	Size   uint64
	Sum    []byte
}

type Data struct {
	Number uint32
	Bytes  []byte
}

type Sent struct {
	Number uint32
	Sum    [32]byte
}

// State is for what the person sees, and lets the app send more.
type State struct {
	Number uint32
	What   string
	Taken  uint64 // bytes of all files on this link. At most Window more may be on their way
	Tries  uint32 // with NeedsPassword: so many are left
}

const Window = 4 << 20

const (
	Waits         = "waits"    // for a free box
	Takes         = "takes"    // go on
	Checks        = "checks"   // it has the whole file
	NeedsPassword = "password" // it can't look into it without one
)

// Password is the answer to NeedsPassword. An empty one: nobody has it. It goes to the scanner alone, inside the link, and into no log.
type Password struct {
	Number   uint32
	Password string
}

// Results is text.Signed as a message: here, and wherever the app passes it on to a device (files.Checked, reach).
type Results struct {
	Text, PQ, Classic []byte
}

func Pack(s text.Signed) []byte { return ssh.Marshal(Results{s.Text, s.PQ[:], s.Classic}) }

func Unpack(b []byte) (s text.Signed, err error) {
	r, err := Read[Results](b)
	if err != nil || len(r.PQ) != len(s.PQ) {
		return s, errors.Join(err, errors.New("scan: these aren't signed results"))
	}
	return text.Signed{Text: r.Text, PQ: [3309]byte(r.PQ), Classic: r.Classic}, nil
}

func Read[T any](b []byte) (v T, err error) {
	if err = ssh.Unmarshal(b, &v); err != nil {
		err = fmt.Errorf("scan: malformed message: %w", err)
	}
	return v, err
}

// Send is link.Messages.Send.
type Send func(link.Type, []byte) error

func (s Send) Say(t link.Type, v any) error { return s(t, ssh.Marshal(v)) }

// What a result can be. Only these three.
const (
	Clean     = "clean"
	Threat    = "threat"
	Unchecked = "unchecked"
)

// Why something couldn't be checked, or a scanner doesn't work now. App and devices have words for each, and show WhyError for any other.
const (
	WhyPassword   = "password"       // it has one, and nobody has typed it
	WhyDamaged    = "damaged"        // the archive isn't whole
	WhyUnknown    = "unknown-kind"   // packed in a way that nothing here can open
	WhyTooLarge   = "too-large"      // the file, or what comes out of it
	WhyTooDeep    = "too-deep"       // archives in archives
	WhyTooMany    = "too-many"       // parts
	WhyTime       = "time"           // it took too long
	WhyMemory     = "memory"         // opening it needs too much
	WhySuspicious = "suspicious"     // ClamAV knows no threat in it, but this looks like one
	WhyOld        = "old-signatures" // older than MaxAge
	WhyProof      = "no-proof"       // the scanner hasn't found its own test files, so it says nothing about others
	WhyNoScanner  = "no-scanner"     // none is there, or none can be reached now
	WhyEset       = "eset"           // ESET was chosen beside ClamAV, and doesn't answer
	WhyEsetPart   = "eset-part"      // ESET couldn't look into all of it
	WhyError      = "error"
)

var whys = map[string]bool{WhyPassword: true, WhyDamaged: true, WhyUnknown: true, WhyTooLarge: true, WhyTooDeep: true, WhyTooMany: true, WhyTime: true,
	WhyMemory: true, WhySuspicious: true, WhyOld: true, WhyProof: true, WhyNoScanner: true, WhyEset: true, WhyEsetPart: true}

// Verdict is what has come of one file or one part. The zero value means that it wasn't checked: something forgotten never counts as clean.
type Verdict struct{ Result, Word string }

func Not(why string) Verdict { return Verdict{Unchecked, why} }

// Known puts any verdict into one of the three forms.
func (v Verdict) Known() Verdict {
	switch v.Result {
	case Clean:
		return Verdict{Result: Clean}
	case Threat:
		return Verdict{Threat, name(v.Word)}
	}
	if !whys[v.Word] {
		return Not(WhyError)
	}
	return Not(v.Word)
}

// name is the name of a threat, as it stands in lists and logs. ClamAV's are plain, but the box that says it may be broken into.
func name(s string) string {
	b := []rune{}
	for _, r := range s {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) {
			r = '?'
		}
		if b = append(b, r); len(b) == maxWord {
			break
		}
	}
	if len(b) == 0 {
		return "unnamed"
	}
	return string(b)
}

// Worst is the verdict about something with these parts: one threat is enough, however much of the rest couldn't be checked, and it is clean
// only if every part is. A missing password comes before other reasons, because it is the only one that a person can do something about.
func Worst(parts ...Verdict) Verdict {
	worst := Not(WhyError)
	for i, p := range parts {
		if p = p.Known(); i == 0 || rank(p) > rank(worst) {
			worst = p
		}
	}
	return worst
}

func rank(v Verdict) int {
	switch {
	case v.Result == Threat:
		return 4
	case v == Not(WhyPassword):
		return 3
	case v == Not(WhyError): // whoever knows more has the word
		return 1
	case v.Result == Unchecked:
		return 2
	}
	return 0
}

// Rule is what counts for copies with one device (access.List.Files).
type Rule int

const (
	Only  Rule = iota // only files that are clean. The zero value, so a forgotten rule is the strict one
	Noted             // also files that couldn't be checked, and everybody sees it
	Free              // there is no scanner, and nobody has asked for one
)

// Copy collects the results of one copy, for whoever receives it, and for a device that notes them. It isn't for several goroutines.
type Copy struct {
	MainKey text.Fingerprint
	Random  text.Random                            // made by the receiver of this copy and never used again
	Scanner func(keys text.Hash) (text.Pair, bool) // from the signed list: access.List.Scanner
	files   map[text.Hash]found
	Threats []text.ScannedFile // of this copy, in the order in which they were signed
}

type found struct {
	size uint64
	Verdict
}

// Entry is one line of signed results.
func Entry(sum text.Hash, size uint64, v Verdict) text.ScannedFile {
	f := text.ScannedFile{Sum: sum, Size: size}
	if v = v.Known(); v.Word != "" {
		f.Word = &v.Word
	}
	f.Result = v.Result
	return f
}

// Take checks a signed text and remembers what it says. An error: it isn't about this copy, or no scanner of the list has signed it.
// An honest app never brings such a one.
func (c *Copy) Take(s text.Signed) error {
	r, err := text.Read[text.ScanResults](s.Text)
	if err != nil {
		return err
	}
	keys, ok := c.Scanner(r.Scanner)
	if !ok {
		return errors.New("scan: signed by a scanner that nobody has let in")
	}
	if r, err = sign.Open[text.ScanResults](keys, s); err != nil {
		return err
	}
	if r.MainKey != c.MainKey || r.Copy != c.Random {
		return errors.New("scan: results of another copy")
	}
	if len(r.Files) > MaxResults {
		return errors.New("scan: too many results at once")
	}
	if c.files == nil {
		c.files = map[text.Hash]found{}
	}
	for _, f := range r.Files {
		v := Verdict{Result: f.Result}
		if f.Word != nil {
			v.Word = *f.Word
		}
		v = v.Known()
		// A threat stays one. Something that couldn't be checked may be clean later, with its password or another scanner.
		if before, ok := c.files[f.Sum]; !ok || before.Result != Threat && v.Result != Unchecked {
			c.files[f.Sum] = found{f.Size, v}
		}
		if v.Result == Threat {
			c.Threats = append(c.Threats, f)
		}
	}
	return nil
}

// Of is what is known about a file that has come completely, by its SHA-256 and size as the receiver has counted them itself.
func (c *Copy) Of(sum text.Hash, size uint64) Verdict {
	v, _ := c.Known(sum, size)
	return v
}

// Known is Of, and says whether a scanner has said that. Otherwise it may still come.
func (c *Copy) Known(sum text.Hash, size uint64) (Verdict, bool) {
	if size == 0 {
		return Verdict{Result: Clean}, true
	}
	if f, ok := c.files[sum]; ok && f.size == size {
		return f.Verdict, true
	}
	return Not(WhyNoScanner), false
}

// May says whether something with this verdict may be used.
func (r Rule) May(v Verdict) bool {
	switch v = v.Known(); {
	case v.Result == Threat:
		return false
	case v.Result == Clean:
		return true
	}
	return r == Noted || r == Free
}
