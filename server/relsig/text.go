// Package relsig checks releases: the short text that describes one package, its
// signatures, and the list of keys that takes over when a key was withdrawn.
//
// App, server and signing tool use the same files. A release stops if they
// differ, so nothing here depends on the project it lies in.
package relsig

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Every text starts with its label, so a signature never counts for a second purpose.
const (
	AppRelease    = "proidentity-app-release-v1"
	ServerRelease = "proidentity-server-release-v1"
	keyList       = "proidentity-release-keys-v1"
)

// MaxText is the most a text may have, in bytes. The hardware key takes little more.
const MaxText = 2000

const dateForm = "2006-01-02T15:04:05Z"

// Numbers have one form only (no leading zeros) and fit an int everywhere.
const number = `(0|[1-9][0-9]{0,8})`

var (
	versionRe = regexp.MustCompile(`^` + number + `\.` + number + `\.` + number + `$`)
	minOSRe   = regexp.MustCompile(`^` + number + `(\.` + number + `){1,2}$`)
	fileRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	sizeRe    = regexp.MustCompile(`^[1-9][0-9]{0,11}$`)
	countRe   = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)
	hashRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Release describes one package.
type Release struct {
	Label   string // AppRelease or ServerRelease
	System  string // "windows-amd64"
	Version string
	Date    time.Time
	File    string
	Size    int64
	SHA256  string // hex

	// Only in the text of an app.
	MinOS     string // the lowest system it runs on, "10.0.10240"
	Mandatory bool
	Notes     string
}

// Entry is one release in the feed of the apps (latest.json, "releases").
type Entry struct {
	Text []byte `json:"text"` // base64 in the file
	Sigs string `json:"sigs"`
	URL  string `json:"url"` // not signed: the checksum in the text decides
}

// Text returns the text that is signed. It fails if a checker would refuse it.
func (r *Release) Text() ([]byte, error) {
	text := format(r.Label, r.fields())
	if _, err := ParseRelease(r.Label, text); err != nil {
		return nil, err
	}
	return text, nil
}

// fields returns name and value of every field, in the order of the text.
func (r *Release) fields() [][2]string {
	f := [][2]string{{"system", r.System}, {"version", r.Version}, {"date", r.Date.UTC().Format(dateForm)}}
	if r.Label == AppRelease {
		f = append(f, [2]string{"min-os", r.MinOS})
	}
	f = append(f, [][2]string{{"file", r.File}, {"size", strconv.FormatInt(r.Size, 10)}, {"sha256", r.SHA256}}...)
	if r.Label == AppRelease {
		f = append(f, [][2]string{{"mandatory", strconv.FormatBool(r.Mandatory)}, {"notes", r.Notes}}...)
	}
	return f
}

// ParseRelease reads a text with this label. Every text has exactly one form:
// what differs from it in a single byte is refused.
func ParseRelease(label string, text []byte) (*Release, error) {
	if label != AppRelease && label != ServerRelease {
		return nil, errors.New("not the label of a release")
	}
	r := &Release{Label: label}
	v, err := parse(label, text, r.fields())
	if err != nil {
		return nil, err
	}
	r.System, r.Version, r.File, r.SHA256 = v["system"], v["version"], v["file"], v["sha256"]
	if r.Date, err = parseDate(v["date"]); err != nil {
		return nil, err
	}
	switch {
	case r.System == "":
		return nil, errors.New("the text names no system")
	case !versionRe.MatchString(r.Version):
		return nil, errors.New("the text has a malformed version")
	case !fileRe.MatchString(r.File) || strings.Contains(r.File, ".."):
		return nil, errors.New("the text has an unsafe file name")
	case !sizeRe.MatchString(v["size"]):
		return nil, errors.New("the text has a malformed size")
	case !hashRe.MatchString(r.SHA256):
		return nil, errors.New("the text has a malformed checksum")
	}
	r.Size, _ = strconv.ParseInt(v["size"], 10, 64) // sizeRe allows only what fits
	if label == AppRelease {
		r.MinOS, r.Mandatory, r.Notes = v["min-os"], v["mandatory"] == "true", v["notes"]
		if !minOSRe.MatchString(r.MinOS) {
			return nil, errors.New("the text has a malformed lowest system")
		}
		if !r.Mandatory && v["mandatory"] != "false" {
			return nil, errors.New(`the text has something else than "true" or "false" for mandatory`)
		}
	}
	return r, nil
}

// format writes the label, then "name:length in bytes:value" for each field, with
// a newline after every line.
func format(label string, fields [][2]string) []byte {
	var b strings.Builder
	b.WriteString(label + "\n")
	for _, f := range fields {
		b.WriteString(line(f[0], f[1]) + "\n")
	}
	return []byte(b.String())
}

func line(name, value string) string {
	return fmt.Sprintf("%s:%d:%s", name, len(value), value)
}

// parse returns the values of a text that has exactly this label and these fields.
func parse(label string, text []byte, fields [][2]string) (map[string]string, error) {
	if len(text) > MaxText {
		return nil, fmt.Errorf("the text is longer than %d bytes", MaxText)
	}
	if !utf8.Valid(text) {
		return nil, errors.New("the text isn't UTF-8")
	}
	lines := strings.Split(string(text), "\n")
	if lines[0] != label {
		return nil, fmt.Errorf("the text isn't a %s", label)
	}
	// After the last newline there is nothing, so the last element is empty.
	if len(lines) != len(fields)+2 || lines[len(lines)-1] != "" {
		return nil, errors.New("the text has another number of lines")
	}
	values := map[string]string{}
	for i, f := range fields {
		l := lines[i+1]
		p := strings.SplitN(l, ":", 3)
		if len(p) != 3 || l != line(f[0], p[2]) {
			return nil, fmt.Errorf("the text has no correct field %q in line %d", f[0], i+2)
		}
		if strings.ContainsFunc(p[2], unicode.IsControl) {
			return nil, fmt.Errorf("the text has a control character in %q", f[0])
		}
		values[f[0]] = p[2]
	}
	return values, nil
}

func parseDate(s string) (time.Time, error) {
	t, err := time.Parse(dateForm, s)
	// time.Parse also takes "9:00" and fractions of a second.
	if err != nil || t.Format(dateForm) != s {
		return time.Time{}, errors.New("the text has a malformed date")
	}
	return t, nil
}

// Newer reports whether a is higher than b. Both are versions, or lowest systems,
// from a checked text.
func Newer(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(as), len(bs)) {
		an, bn := 0, 0
		if i < len(as) {
			an, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			bn, _ = strconv.Atoi(bs[i])
		}
		if an != bn {
			return an > bn
		}
	}
	return false
}
