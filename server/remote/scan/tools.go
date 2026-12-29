package scan

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What the scanner makes of the words of ClamAV and 7-Zip. Both run in the box, and whatever they say that isn't expected means that the file
// wasn't checked. Tried with ClamAV 1.4.6 and 7-Zip 25.01 on Debian 13.

// ClamOptions are for the one clamscan of a box: it has loaded its signatures and waits for the names of files in the pipe list. Names are
// random numbers of our own.
func ClamOptions(list, temporary string) []string {
	return []string{"--stdout", "--no-summary", "--file-list=" + list, "--tempdir=" + temporary, "--allmatch=no",
		fmt.Sprintf("--max-filesize=%d", MaxFile), fmt.Sprintf("--max-scansize=%d", MaxParts), fmt.Sprintf("--max-files=%d", MaxCount), fmt.Sprintf("--max-recursion=%d", MaxDepth+1),
		"--max-scantime=0", "--alert-exceeds-max=yes", "--alert-encrypted=yes", "--detect-pua=yes", "--heuristic-alerts=yes", "--bytecode-timeout=10000"}
}

// Clam reads what clamscan has said about one file. It doesn't say where its lines about one end. So whoever writes a name writes that of a
// harmless file of one byte behind it, and reads up to the line about that one.
func Clam(file string, lines []string) Verdict {
	var all []Verdict
	for _, l := range lines {
		said, ours := strings.CutPrefix(l, file+": ")
		if !ours {
			continue // warnings
		}
		found, bad := strings.CutSuffix(said, " FOUND")
		switch {
		case said == "OK", strings.HasPrefix(found, "PUA.Win.Exploit.CVE_2012_1461-"): // a gzip with several parts, and 7-Zip opens them all
			all = append(all, Verdict{Result: Clean})
		case !bad:
			all = append(all, Not(WhyError)) // "Empty file", "No such file or directory", "Access denied"
		case strings.HasPrefix(found, "Heuristics.Encrypted."), strings.HasPrefix(found, "PUA.") && strings.Contains(found, "Encrypted"):
			all = append(all, Not(WhyPassword))
		case strings.HasPrefix(found, "Heuristics.Limits.Exceeded.MaxRecursion"):
			all = append(all, Not(WhyTooDeep))
		case strings.HasPrefix(found, "Heuristics.Limits.Exceeded.MaxFiles"):
			all = append(all, Not(WhyTooMany))
		case strings.HasPrefix(found, "Heuristics.Limits.Exceeded."):
			all = append(all, Not(WhyTooLarge))
		case strings.HasPrefix(found, "PUA."), strings.HasPrefix(found, "Heuristics.Phishing."), strings.HasPrefix(found, "Heuristics.Broken."):
			all = append(all, Not(WhySuspicious))
		default:
			all = append(all, Verdict{Threat, found})
		}
	}
	return Worst(all...)
}

// OfficeLocked is what lies in an Office file with a password. ClamAV may call such a file clean, and 7-Zip opens only the outer part. So
// where it comes out, the file needs the password.
const OfficeLocked = "EncryptedPackage"

// IsProgram says whether a file is a program for Windows, Linux or a Mac, by its first bytes.
func IsProgram(head []byte) bool {
	for _, m := range []string{"MZ", "\x7fELF", "\xcf\xfa\xed\xfe", "\xce\xfa\xed\xfe", "\xca\xfe\xba\xbe"} {
		if bytes.HasPrefix(head, []byte(m)) {
			return true
		}
	}
	return false
}

var (
	noArchive   = regexp.MustCompile(`(?m)^Can ?not open the file as archive`) // not in the name of a part
	wrongSecret = regexp.MustCompile(`Wrong password|encrypted archive`)
	noMethod    = regexp.MustCompile(`Unsupported Method`)
	noMemory    = regexp.MustCompile(`Can't allocate required memory`)
	badLink     = regexp.MustCompile(`^ERROR: Dangerous (symbolic )?link (path|via another link) was ignored : `)
)

// MostSaid is how much of what 7-Zip says is kept.
const MostSaid = 1 << 20

// onlyLinks: 7-Zip has unpacked all but links that lead out of the folder. Nobody needs those here.
func onlyLinks(said string) bool {
	links := 0
	for line := range strings.Lines(said) {
		if badLink.MatchString(line) {
			links++
		} else if strings.HasPrefix(line, "ERROR") {
			return false
		}
	}
	return links > 0 && len(said) < MostSaid
}

// SevenZip reads how "7z x" has ended. archive is false if it is none, and then there is nothing more to open. The zero Verdict is never
// given: Clean means only that every part has come out whole, and each of them is checked now. tooLarge: it was ended because of a limit
// for its files. loose: the file isn't an archive itself, as a program (IsProgram). In one of these 7-Zip looks for an installer, and often takes
// something else for the beginning of an archive.
func SevenZip(code int, said string, tooLarge, loose bool) (archive bool, v Verdict) {
	switch {
	case tooLarge:
		return true, Not(WhyTooLarge)
	case code == 0, code == 2 && onlyLinks(said):
		return true, Verdict{Result: Clean}
	case code == 2 && noArchive.MatchString(said):
		return false, Verdict{Result: Clean}
	case wrongSecret.MatchString(said):
		return true, Not(WhyPassword)
	case loose && (code == 1 || code == 2):
		return false, Verdict{Result: Clean}
	case noMethod.MatchString(said):
		return true, Not(WhyUnknown)
	case noMemory.MatchString(said):
		return true, Not(WhyMemory)
	case code == 1 || code == 2:
		return true, Not(WhyDamaged)
	}
	return true, Not(WhyError) // it was killed, or has crashed
}

// Opened is what 7-Zip has opened: the first archive that it finds, wherever that begins, and only that one.
type Opened struct {
	Kind   string // as 7-Zip calls it
	End    int64  // the place in the file. 0: it doesn't say
	Behind int64  // so much follows there
}

// Installer says whether it is a kind that installers bring behind their program. 7-Zip takes no other place in a program for one of these, as it
// does with zstd, gzip and zip (3,400 programs of Debian and Windows).
func (o Opened) Installer() bool {
	return slices.Contains([]string{"7z", "Rar", "Rar5", "Cab", "Nsis"}, o.Kind)
}

// SevenOpened reads that from the lines with which 7-Zip begins ("-bso1"). What the file itself can say, such as its comment, comes after them.
func SevenOpened(said string) (o Opened) {
	for line := range strings.Lines(said) {
		what, value, ok := strings.Cut(strings.TrimRight(line, "\r\n"), " = ")
		n, _ := strconv.ParseInt(value, 10, 64)
		switch {
		case !ok, what == "Path", what == "Open WARNING":
		case what == "Type":
			o.Kind = value
		case what == "Offset", what == "Physical Size":
			o.End += n
		case what == "Tail Size":
			o.Behind = n
		default:
			return o
		}
	}
	return o
}

// MaxAge: with older signatures nothing counts as clean.
const MaxAge = 72 * time.Hour

// Signatures says when ClamAV's signatures were made and by which version of the engine they want to be read. line is the first one of
// daily.info, which lies in daily.cvd (sigtool --unpack): ClamAV's makers have signed that file, and ClamAV checks it when it loads the
// signatures. The same line at the beginning of daily.cvd itself anybody can change unnoticed.
func Signatures(line []byte) (made time.Time, number, level uint64, err error) {
	f := strings.Split(string(line[:min(len(line), 512)]), ":")
	if len(f) < 5 || f[0] != "ClamAV-VDB" {
		return made, 0, 0, errors.New("scan: this isn't a file with signatures")
	}
	made, e1 := time.Parse("02 Jan 2006 15-04 -0700", f[1])
	number, e2 := strconv.ParseUint(f[2], 10, 64)
	level, e3 := strconv.ParseUint(f[4], 10, 64)
	return made, number, level, errors.Join(e1, e2, e3)
}

// TooOld says whether signatures don't count any more. If they were made in the future, a clock is wrong, and nobody knows.
func TooOld(made, now time.Time) bool { return now.Sub(made) > MaxAge || made.Sub(now) > 24*time.Hour }

// TimeFor is how long looking into a file of this size may take, with everything in it. Large installers need up to 2 s for each MB, and nobody
// waits for more than an hour.
func TimeFor(size uint64) time.Duration {
	return min(2*time.Minute+time.Duration(size>>20)*3*time.Second, 55*time.Minute)
}

// archives are the beginnings of files that have others in them. If nothing here has opened such a one, nobody has looked into it, whatever
// ClamAV says.
var archives = [][]byte{[]byte("PK\x03\x04"), []byte("Rar!\x1a\x07"), []byte("7z\xbc\xaf\x27\x1c"), []byte("\x1f\x8b\x08"), []byte("BZh"), []byte("\xfd7zXZ\x00"), []byte("\x28\xb5\x2f\xfd"),
	[]byte("\x04\x22\x4d\x18"), []byte("LZIP"), []byte("\x89LZO\x00"), []byte("LRZI"), []byte("MSCF"), []byte("ISc("), []byte("hsqs"), []byte("MSWIM\x00\x00\x00"), []byte("7kSt"), []byte("zPQ"),
	[]byte("xar!"), []byte("QFI\xfb"), []byte("KDMV"), []byte("vhdxfile"), []byte("LUKS\xba\xbe"), []byte("PAR2\x00PKT"), []byte("Salted__"), []byte("age-encryption.org/"),
	[]byte("-----BEGIN PGP MESSAGE-----"), []byte("\x8c\x0d\x04"), []byte("\x84\x5e\x03"), []byte("\x85\x01\x0c\x03"), []byte("\x85\x02\x0c\x03")} // GnuPG: a password, or the usual keys

// IsArchive says whether a file looks like one, by its beginning.
func IsArchive(head []byte) bool {
	for _, m := range archives {
		if bytes.HasPrefix(head, m) {
			return true
		}
	}
	// LZ4 as it was first, and what LZ4 and Zstandard skip in front of the real beginning.
	if len(head) >= 4 && (string(head[:4]) == "\x02\x21\x4c\x18" || head[0]&0xf0 == 0x50 && string(head[1:4]) == "\x2a\x4d\x18") {
		return true
	}
	return len(head) >= 14 && string(head[7:14]) == "**ACE**"
}
