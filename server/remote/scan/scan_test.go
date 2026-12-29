package scan_test

import (
	"crypto/sha256"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/scan"
	"proidentity/remote/text"
)

var (
	main     = vectors.Fingerprint("main key")
	scanner  = text.Hash(vectors.Seed("scanner"))
	sum      = func(s string) text.Hash { return sha256.Sum256([]byte(s)) }
	yes      = scan.Verdict{Result: scan.Clean}
	eicar    = scan.Verdict{Result: scan.Threat, Word: "Eicar-Test-Signature"}
	password = scan.Not(scan.WhyPassword)
)

func results(copy text.Random, key string, files ...text.ScannedFile) text.Signed {
	return vectors.Must(vectors.Key(key).Sign(text.ScanResults{MainKey: main, Scanner: scanner, Copy: copy, Files: files}))
}

func aCopy() *scan.Copy {
	return &scan.Copy{MainKey: main, Random: vectors.Seed("copy"), Scanner: func(keys text.Hash) (text.Pair, bool) { return vectors.Pair("scanner"), keys == scanner }}
}

// Only what a scanner of the list has signed for exactly this copy counts, and only for exactly this content.
func TestResults(t *testing.T) {
	clean := scan.Entry(sum("a"), 1, yes)
	c := aCopy()
	other := func(f func(*text.ScanResults)) text.Signed {
		r := text.ScanResults{MainKey: main, Scanner: scanner, Copy: c.Random, Files: []text.ScannedFile{clean}}
		f(&r)
		return vectors.Must(vectors.Key("scanner").Sign(r))
	}
	changed := results(c.Random, "scanner", scan.Entry(sum("a"), 1, scan.Not(scan.WhyDamaged)))
	changed.Text = other(func(*text.ScanResults) {}).Text
	for what, s := range map[string]text.Signed{
		"another copy":        results(vectors.Seed("the copy before"), "scanner", clean),
		"another key":         results(c.Random, "server", clean),
		"changed":             changed,
		"another main key":    other(func(r *text.ScanResults) { r.MainKey = vectors.Fingerprint("another") }),
		"no scanner":          other(func(r *text.ScanResults) { r.Scanner = sum("a device") }),
		"something else":      vectors.Must(vectors.Key("scanner").Sign(text.ScanReport{MainKey: main, Scanner: scanner, Works: true, Engine: "1.4.6"})),
		"more than it can be": other(func(r *text.ScanResults) { r.Files = slices.Repeat([]text.ScannedFile{clean}, scan.MaxResults+1) }),
	} {
		if c.Take(s) == nil {
			t.Errorf("%s: taken", what)
		}
	}
	if got := c.Of(sum("a"), 1); got != scan.Not(scan.WhyNoScanner) {
		t.Fatalf("before any result: %v", got)
	}
	s := vectors.Must(scan.Unpack(scan.Pack(results(c.Random, "scanner", clean, text.ScannedFile{Sum: sum("b"), Size: 2, Result: "fine"}))))
	if err := c.Take(s); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		sum  text.Hash
		size uint64
		want scan.Verdict
	}{{sum("a"), 1, yes}, {sum("a"), 2, scan.Not(scan.WhyNoScanner)}, {sum("b"), 2, scan.Not(scan.WhyError)}, {sum("c"), 1, scan.Not(scan.WhyNoScanner)}, {sum(""), 0, yes}} {
		if got := c.Of(x.sum, x.size); got != x.want {
			t.Errorf("%x, %d bytes: %v instead of %v", x.sum[:4], x.size, got, x.want)
		}
	}
}

// A threat stays one, whatever comes later. With its password something may become clean.
func TestLaterResults(t *testing.T) {
	c := aCopy()
	say := func(result, word string) scan.Verdict {
		if err := c.Take(results(c.Random, "scanner", scan.Entry(sum("a"), 1, scan.Verdict{Result: result, Word: word}))); err != nil {
			t.Fatal(err)
		}
		return c.Of(sum("a"), 1)
	}
	for i, x := range []struct {
		result, word string
		want         scan.Verdict
	}{{scan.Unchecked, scan.WhyPassword, password}, {scan.Clean, "", yes}, {scan.Unchecked, scan.WhyTime, yes}, {scan.Threat, eicar.Word, eicar}, {scan.Clean, "", eicar}, {scan.Unchecked, scan.WhyTime, eicar}} {
		if got := say(x.result, x.word); got != x.want {
			t.Errorf("%d: %v instead of %v", i, got, x.want)
		}
	}
}

func TestRule(t *testing.T) {
	var forgotten scan.Verdict
	for _, x := range []struct {
		v                 scan.Verdict
		only, noted, free bool
	}{{yes, true, true, true}, {eicar, false, false, false}, {password, false, true, true}, {forgotten, false, true, true}, {scan.Verdict{Result: "Clean"}, false, true, true}} {
		if scan.Only.May(x.v) != x.only || scan.Noted.May(x.v) != x.noted || scan.Free.May(x.v) != x.free {
			t.Errorf("%v: %v %v %v", x.v, scan.Only.May(x.v), scan.Noted.May(x.v), scan.Free.May(x.v))
		}
	}
	if scan.Rule(0) != scan.Only {
		t.Error("a forgotten rule isn't the strict one")
	}
	if got := scan.Worst(); got.Result != scan.Unchecked {
		t.Errorf("nothing: %v", got)
	}
	if got := scan.Worst(yes, password, eicar, yes); got != eicar {
		t.Errorf("one threat among others: %v", got)
	}
	if got := scan.Worst(yes, scan.Not(scan.WhyError), scan.Not(scan.WhyTooLarge), yes); got != scan.Not(scan.WhyTooLarge) {
		t.Errorf("one reason is known: %v", got)
	}
	if got := scan.Worst(yes, scan.Not(scan.WhyDamaged), password, yes); got != password {
		t.Errorf("one part that wasn't checked: %v", got)
	}
	if got := (scan.Verdict{Result: scan.Threat, Word: "a\n\u202eb" + strings.Repeat("x", 200)}).Known().Word; got != "a??b"+strings.Repeat("x", 96) {
		t.Errorf("the name of a threat: %q", got)
	}
}

// As ClamAV 1.4.6 and 7-Zip 25.01 have said it on a real Debian 13.
func TestWords(t *testing.T) {
	for _, x := range []struct {
		lines string
		want  scan.Verdict
	}{
		{"/f: OK", yes},
		{"/f: Eicar-Test-Signature FOUND\n/f: Eicar-Signature FOUND\n/f: Heuristics.Encrypted.7Zip FOUND", eicar},
		{"/f: Heuristics.Encrypted.Zip FOUND\n/f: Eicar-Test-Signature FOUND", eicar},
		{"/f: Heuristics.Encrypted.PDF FOUND", password},
		{"/f: PUA.Win.Exploit.CVE_2012_1461-1 FOUND", yes},
		{"/f: Heuristics.Limits.Exceeded.MaxFileSize FOUND", scan.Not(scan.WhyTooLarge)},
		{"/f: Heuristics.Limits.Exceeded.MaxRecursion FOUND", scan.Not(scan.WhyTooDeep)},
		{"/f: PUA.Win.Packer.Example-1 FOUND", scan.Not(scan.WhySuspicious)},
		{"/f: No such file or directory", scan.Not(scan.WhyError)},
		{"/f: Empty file", scan.Not(scan.WhyError)},
		{"/other: OK", scan.Not(scan.WhyError)},
		{"WARNING: /f: Can't access file", scan.Not(scan.WhyError)},
		{"", scan.Not(scan.WhyError)},
	} {
		if got := scan.Clam("/f", strings.Split(x.lines, "\n")); got != x.want {
			t.Errorf("%q: %v instead of %v", x.lines, got, x.want)
		}
	}
	for _, x := range []struct {
		code     int
		said     string
		tooLarge bool
		program  bool
		archive  bool
		want     scan.Verdict
	}{
		{0, "", false, false, true, yes},
		{0, "", false, true, true, yes}, // an installer
		{2, "ERROR: zstd\nUnexpected end of archive", false, true, false, yes},
		{2, "ERROR: Wrong password : setup", false, true, true, password},
		{2, "ERROR: u.elf\nCannot open the file as archive", false, false, false, yes},
		{2, "ERROR: Wrong password : in/e.com", false, false, true, password},
		{2, "ERROR: s-pwh.7z : Cannot open encrypted archive. Wrong password?", false, false, true, password},
		{2, "ERROR: Data Error in encrypted file. Wrong password? : in/e.com", false, false, true, password},
		{2, "ERROR: Data Error : Cannot open the file as archive", false, false, true, scan.Not(scan.WhyDamaged)}, // the name of a part
		{2, "ERRORS:\nUnexpected end of archive", false, false, true, scan.Not(scan.WhyDamaged)},
		{2, "ERROR: fake.zip\nIs not archive", false, false, true, scan.Not(scan.WhyDamaged)},
		{2, "ERROR: Unsupported Method : e.com", false, false, true, scan.Not(scan.WhyUnknown)},
		{2, "ERROR: Can't allocate required memory!", false, false, true, scan.Not(scan.WhyMemory)},
		{2, "ERROR: Dangerous link path was ignored : t/b : ../../x\nERROR: Dangerous symbolic link path was ignored : t/c : /x", false, false, true, yes},
		{2, "ERROR: Dangerous link via another link was ignored : usr/bin/ar : bin/busybox", false, false, true, yes},
		{2, "ERROR: Dangerous link path was ignored : t/b : ../../x\nERROR: Data Error : t/c", false, false, true, scan.Not(scan.WhyDamaged)},
		{2, strings.Repeat("ERROR: Dangerous link path was ignored : t/b : ../../x\n", 30000), false, false, true, scan.Not(scan.WhyDamaged)}, // the rest is cut off
		{1, "WARNINGS:\nHeaders Error", false, false, true, scan.Not(scan.WhyDamaged)},
		{-1, "", true, false, true, scan.Not(scan.WhyTooLarge)},
		{-1, "", false, false, true, scan.Not(scan.WhyError)},
		{255, "Break signaled", false, false, true, scan.Not(scan.WhyError)},
	} {
		if archive, got := scan.SevenZip(x.code, x.said, x.tooLarge, x.program); got != x.want || archive != x.archive {
			t.Errorf("%d %q: %v %v instead of %v %v", x.code, x.said, archive, got, x.archive, x.want)
		}
	}
}

// What 7-Zip 25.01 says about two ZIP files one behind the other, and about one behind a program. A comment in the file can't say anything else.
func TestSevenOpened(t *testing.T) {
	const two = "\nExtracting archive: this\n\nWARNINGS:\nThere are data after the end of archive\n\n--\nPath = this\nOpen WARNING: Cannot open the file as [zip] archive\nType = zip\nWARNINGS:\nThere are data after the end of archive\n"
	for said, want := range map[string]scan.Opened{
		two + "Offset = 10\nPhysical Size = 150\nTail Size = 124\nCharacteristics = Local Central\n": {Kind: "zip", End: 160, Behind: 124},
		two + "Physical Size = 150\nComment = \nTail Size = 0\nOffset = 7\nType = 7z\n":              {Kind: "zip", End: 150},
		"--\nPath = this\nType = gzip\nHeaders Size = 10\n":                                          {Kind: "gzip"},
		"": {},
	} {
		if got := scan.SevenOpened(said); got != want {
			t.Errorf("%+v instead of %+v", got, want)
		}
	}
}

// A small part of Word and Excel files up to 2003 (OLEStream) isn't an lzma file, and a real one is.
func TestNotAs(t *testing.T) {
	for head, lzma := range map[string]bool{
		"\x01\x00\x00\x02\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00": false,
		"\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00": false,
		"\x5d\x00\x00\x80\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00\x22":                     true, // xz --format=lzma
		"\x5d\x00\x00\x00\x03\x05\x00\x00\x00\x00\x00\x00\x00\x00":                         true, // 48 MB, and the size of the content
		"\x5d\x00\x10\x00\x03\x05\x00\x00\x00\x00\x00\x00\x00\x00":                         false,
		"hello, this is a text": false,
		"short":                 false,
	} {
		if not := slices.Contains(scan.NotAs([]byte(head)), "-stxlzma"); not == lzma {
			t.Errorf("%q: lzma %v", head, !not)
		}
	}
}

func TestIsArchive(t *testing.T) {
	for head, want := range map[string]bool{
		"\x04\x22\x4d\x18": true, "\x02\x21\x4c\x18": true, "\x5a\x2a\x4d\x18\x04\x00\x00\x00": true, "-----BEGIN PGP MESSAGE-----\n": true, "\x8c\x0d\x04\x09\x03\x0a": true,
		"\x04\x22": false, "hello": false, "-----BEGIN CERTIFICATE-----": false, "": false,
	} {
		if scan.IsArchive([]byte(head)) != want {
			t.Errorf("%q: %v", head, !want)
		}
	}
}

func TestSignatures(t *testing.T) {
	made, number, level, err := scan.Signatures([]byte("ClamAV-VDB:27 Dec 2026 06-25 +0000:28223:355842:90:X:X:svc.clamav-publisher:1798352728"))
	if err != nil || number != 28223 || level != 90 || !made.Equal(time.Date(2026, 12, 27, 6, 25, 0, 0, time.UTC)) {
		t.Fatal(made, number, level, err)
	}
	for age, old := range map[time.Duration]bool{0: false, 71 * time.Hour: false, 73 * time.Hour: true, -23 * time.Hour: false, -25 * time.Hour: true} {
		if scan.TooOld(made, made.Add(age)) != old {
			t.Errorf("%v old: %v", age, !old)
		}
	}
	for _, s := range []string{"", "ClamAV-VDB:", "ClamAV-VDB:yesterday:1:1:90:", "something else:27 Dec 2026 06-25 +0000:1:1:90:"} {
		if _, _, _, err := scan.Signatures([]byte(s)); err == nil {
			t.Errorf("%q: taken", s)
		}
	}
}

// ESET only ever makes a result worse, whatever it says, and what nobody knows is never clean.
func TestBeside(t *testing.T) {
	const nothing, twice = scan.EsetNothing, 10
	eset, part, theirs := scan.Not(scan.WhyEset), scan.Not(scan.WhyEsetPart), scan.Verdict{Result: scan.Threat, Word: scan.EsetName}
	for _, x := range []struct {
		opened, rest int
		clean        scan.Verdict // what becomes of a clean file
		damaged      scan.Verdict // and of one that the box couldn't check
	}{
		{0, 0, yes, scan.Not(scan.WhyDamaged)}, {0, 1, theirs, theirs}, {0, 50, theirs, theirs}, {1, 0, theirs, theirs}, {50, nothing, theirs, theirs}, {10, 50, theirs, theirs},
		{0, 10, part, scan.Not(scan.WhyDamaged)}, {twice, 10, part, scan.Not(scan.WhyDamaged)},
		{10, 0, yes, scan.Not(scan.WhyDamaged)}, // an archive with a password, and all that is in it has come out
		{10, 100, eset, scan.Not(scan.WhyDamaged)}, {100, 10, eset, scan.Not(scan.WhyDamaged)}, {nothing, 0, eset, scan.Not(scan.WhyDamaged)},
	} {
		if got := scan.Beside(yes, false, x.opened, x.rest); got != x.clean {
			t.Errorf("%d and %d for a clean file: %v instead of %v", x.opened, x.rest, got, x.clean)
		}
		if got := scan.Beside(scan.Not(scan.WhyDamaged), false, x.opened, x.rest); got != x.damaged {
			t.Errorf("%d and %d for a damaged one: %v instead of %v", x.opened, x.rest, got, x.damaged)
		}
	}
	good := func(v scan.Verdict) int {
		return map[string]int{scan.Clean: 2, scan.Unchecked: 1, scan.Threat: 0}[v.Known().Result]
	}
	for _, box := range []scan.Verdict{yes, eicar, password, scan.Not(scan.WhyError), {}, {Result: "fine"}} {
		for opened := -2; opened < 300; opened++ {
			for _, rest := range []int{nothing, 0, 1, 2, 10, 50, 99, 100, 255, opened} {
				got := scan.Beside(box, false, opened, rest)
				if good(got) > good(box) || got.Result == scan.Clean && (rest != 0 || opened != 0 && opened != 10) {
					t.Errorf("%v with %d and %d becomes %v", box, opened, rest, got)
				}
				if got := scan.Beside(box, true, opened, rest); got.Result != scan.Threat {
					t.Errorf("a file that has disappeared, with %d and %d: %v", opened, rest, got)
				}
			}
		}
	}
	if got := scan.Beside(eicar, true, 50, 50); got != eicar {
		t.Errorf("ClamAV knows its name: %v", got)
	}
}

func TestEsetWords(t *testing.T) {
	made, err := scan.EsetMade("EM000 Update module 1100 (20260101)\nEM002 Detection engine 30000 (20261227)\nEM003 Archive support 1300 (20260202)\n")
	if err != nil || !made.Equal(time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)) {
		t.Error(made, err)
	}
	for _, s := range []string{"", "EM002 Detection engine 30000", "EM003 Archive support 1300 (20260202)", "EM002 Detection engine 30000 (20269999)"} {
		if made, err := scan.EsetMade(s); err == nil {
			t.Errorf("%q: %v", s, made)
		}
	}
	if log, session := scan.EsetScan("session_id: 15\nlog_name: ods-15.dat\n"); log != "ods-15.dat" || session != "15" {
		t.Error(log, session)
	}
	for _, x := range [][2]string{{"1.4.6", ""}, {"1.4.6", "13.2.58.0"}} {
		if clam, eset := scan.OfEngines(scan.Engines(x[0], x[1])); clam != x[0] || eset != x[1] {
			t.Error(clam, eset)
		}
	}
	if scan.Engines("1.4.6", "") != "1.4.6" {
		t.Error("the report of a scanner without ESET is another one now")
	}
}

// box is a made-up one: a name says what is in it.
type box map[string]struct {
	clam   scan.Verdict
	secret string // needed to open it
	parts  []string
	opens  scan.Verdict
}

func (b box) Clam(f string) scan.Verdict { return b[f].clam }
func (b box) Drop([]string)              {}
func (b box) Give(string, bool)          {}
func (b box) Open(f, secret string) ([]string, bool, scan.Verdict) {
	x := b[f]
	if x.opens == (scan.Verdict{}) {
		return nil, false, yes
	}
	if x.secret != secret && x.secret != "" {
		return nil, true, password
	}
	return x.parts, true, x.opens
}

func TestLook(t *testing.T) {
	b := box{
		"text":       {clam: yes},
		"virus":      {clam: eicar},
		"crashed":    {},
		"disk":       {clam: yes, parts: []string{"text", "virus"}, opens: yes}, // ClamAV sees nothing in it
		"zip":        {clam: yes, parts: []string{"text", "text"}, opens: yes},
		"cut":        {clam: yes, parts: []string{"text"}, opens: scan.Not(scan.WhyDamaged)},
		"cut, virus": {clam: yes, parts: []string{"virus"}, opens: scan.Not(scan.WhyDamaged)},
		"part fails": {clam: yes, parts: []string{"text", "crashed"}, opens: yes},
		"locked":     {clam: password, secret: "right", parts: []string{"text"}, opens: yes},
		"locked bad": {clam: password, secret: "right", parts: []string{"virus"}, opens: yes},
		"pdf":        {clam: password},
		"endless":    {clam: yes, parts: []string{"endless"}, opens: yes},
		"wide":       {clam: yes, parts: make([]string, scan.MaxCount+1), opens: yes},
		"":           {clam: yes},
	}
	for _, x := range []struct {
		file, secret string
		want         scan.Verdict
	}{{"text", "", yes}, {"virus", "", eicar}, {"crashed", "", scan.Not(scan.WhyError)}, {"disk", "", eicar}, {"zip", "", yes}, {"cut", "", scan.Not(scan.WhyDamaged)}, {"cut, virus", "", eicar},
		{"part fails", "", scan.Not(scan.WhyError)}, {"locked", "", password}, {"locked", "wrong", password}, {"locked", "right", yes}, {"locked bad", "right", eicar}, {"pdf", "", password},
		{"endless", "", scan.Not(scan.WhyTooDeep)}, {"wide", "", scan.Not(scan.WhyTooMany)}} {
		if got := scan.Look(b, x.file, x.secret); got != x.want {
			t.Errorf("%q with %q: %v instead of %v", x.file, x.secret, got, x.want)
		}
	}
}
