package scan

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

// ESET beside ClamAV, for whoever has a licence of his own (docs/internal/first-terminal.md, "ESET beside ClamAV"). It only ever makes a result
// worse.

// Eset is the whole switch. It stays "off" in what customers get, until the test with a real, activated ESET has passed; then this line says "on".
// Tests build with -ldflags "-X proidentity/remote/scan.Eset=on".
var Eset = "off"

func EsetOffered() bool { return Eset == "on" }

// What odscan ends with (ESET's manual for 13.2). Whatever else comes, also 100, means that nobody knows.
const (
	EsetClean   = 0
	EsetCleaned = 1 // a threat, which can't be: we always say --readonly
	EsetPart    = 10
	EsetThreat  = 50
	EsetNothing = -1 // no code: ended, too slow, or it isn't there
)

// EsetName is the name of a threat that only ESET has found. Its own name for it stands in the customer's ESET console.
const EsetName = "ESET"

// Beside is the verdict about one file, from that of the box and from what ESET has said about the archives in it (opened: something has come out
// of each of them, and ESET was asked about that, too) and about all the rest. A code is EsetClean where there was nothing to ask about. changed: one of
// the files has disappeared meanwhile, or is another one.
func Beside(box Verdict, changed bool, opened, rest int) Verdict {
	threat := func(code int) bool { return code == EsetCleaned || code == EsetThreat }
	switch {
	case changed, threat(opened), threat(rest):
		return Worst(box, Verdict{Threat, EsetName})
	case opened != EsetClean && opened != EsetPart, rest != EsetClean && rest != EsetPart:
		return Worst(box, Not(WhyEset))
	case rest == EsetPart:
		return Worst(box, Not(WhyEsetPart))
	}
	return Worst(box, Verdict{Result: Clean}) // the box calls an archive clean only if every part has come out of it
}

// EsetProfile is the profile that the customer makes in his ESET.
const EsetProfile = "ProIdentity"

// EsetOptions are for odscan. With --ignore-exclusions it also looks into folders that real-time protection leaves alone.
func EsetOptions(paths ...string) []string {
	return append([]string{"--scan", "--readonly", "--ignore-exclusions", "--show-scan-info", "--profile=" + EsetProfile}, paths...)
}

var (
	esetLog     = regexp.MustCompile(`(?i)log[ _-]?name\W+([\w.-]+)`)
	esetSession = regexp.MustCompile(`(?i)session[ _-]?id\W+([0-9]+)`)
	esetEngine  = regexp.MustCompile(`(?im)^.*(?:EM002|detection engine).*\((20[0-9]{6})\)`)
)

// EsetScan reads what odscan says about a scan (--show-scan-info): under which name it stands in the log, and the number with which it can be stopped.
// Empty: it doesn't say.
func EsetScan(said string) (log, session string) {
	if m := esetLog.FindStringSubmatch(said); m != nil {
		log = m[1]
	}
	if m := esetSession.FindStringSubmatch(said); m != nil {
		session = m[1]
	}
	return log, session
}

// EsetMade is when the virus data was made, from "upd --list-modules". It knows only the day.
func EsetMade(said string) (time.Time, error) {
	if m := esetEngine.FindStringSubmatch(said); m != nil {
		return time.Parse("20060102", m[1])
	}
	return time.Time{}, errors.New("ESET doesn't say how old its virus data is")
}

// EsetAsk is a question to the helper (package eset), and EsetSaid the answer: one line of JSON each. Without a folder it is about ESET itself.
type EsetAsk struct {
	Folder string        `json:"folder,omitempty"` // in EsetFolder
	Names  []string      `json:"names,omitempty"`  // what lies there
	Within time.Duration `json:"within,omitempty"`
}

type EsetSaid struct {
	Code    int       `json:"code"`
	Version string    `json:"version,omitempty"`
	Made    time.Time `json:"made,omitzero"`
	Error   string    `json:"error,omitempty"` // for the log
}

// EsetFolder is where the agent puts what ESET has to look at. If it is there, whoever has set this scanner up has chosen ESET.
const EsetFolder = "/var/lib/proidentity-scanner/eset"

// Engines names both in the report, and OfEngines reads it. eset is empty without ESET.
func Engines(clam, eset string) string {
	if eset == "" {
		return clam
	}
	return clam + ", ESET " + eset
}

func OfEngines(both string) (clam, eset string) {
	clam, eset, _ = strings.Cut(both, ", ESET ")
	return clam, eset
}

// EsetSamples are for the proof that ESET works, each with the codes that count. With the test virus it stands in the customer's ESET console, so that
// one comes only once a day. It lies in a ZIP, because ESET also calls that clean if archives are switched off in the profile.
func EsetSamples(virus bool) []EsetSample {
	list := []EsetSample{{plain, []int{EsetClean}}, {locked(plain, "harmless"), []int{EsetPart}}}
	if virus {
		list = append(list, EsetSample{zipped(TestVirus()), []int{EsetThreat, EsetCleaned}})
	}
	return list
}

type EsetSample struct {
	Body []byte
	Want []int
}
