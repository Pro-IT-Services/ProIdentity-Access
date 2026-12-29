package relsig

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// agentRelease is the label of the agent for remote management. Its text covers the files for all
// systems, so a release of the agent needs one touch of the key.
const agentRelease = "proidentity-agent-release-v1"

// AgentRelease describes the agent for all systems. It lies only in this copy of the package. The signing tool of the releases reads it from
// here, too.
type AgentRelease struct {
	Version string
	Date    time.Time
	// Oldest is the oldest version that may still run. No device goes back below it. It is always an
	// earlier one that has worked, so there is something to go back to. "0.0.0": all may.
	Oldest     string
	MinWindows string // the lowest Windows it runs on, "10.0.14393"
	Files      []AgentFile
}

// AgentFile is one file of it.
type AgentFile struct {
	System string // one of AgentSystems
	File   string
	Size   int64
	SHA256 string // hex
}

// AgentSystems are all files that a release has, in the order of the text. An older program skips
// what it doesn't know, so later ones can be added.
var AgentSystems = []string{
	"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64",
	"unix-setup", // the script for Linux and the Mac. It has the checksums of the four above in it
	"windows-amd64",
	"windows-amd64-rdphelper",
	"windows-amd64-setup", // the MSI, with the two above in it
}

var systemRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// File returns the file for a system, false if there is none.
func (r *AgentRelease) File(system string) (AgentFile, bool) {
	i := slices.IndexFunc(r.Files, func(f AgentFile) bool { return f.System == system })
	if i < 0 {
		return AgentFile{}, false
	}
	return r.Files[i], true
}

// Text returns the text that is signed. It fails if a checker would refuse it, or if a file is missing.
func (r *AgentRelease) Text() ([]byte, error) {
	for _, s := range AgentSystems {
		if _, ok := r.File(s); !ok {
			return nil, fmt.Errorf("the release has no file for %s", s)
		}
	}
	text := format(agentRelease, r.fields())
	if _, err := ParseAgentRelease(text); err != nil {
		return nil, err
	}
	return text, nil
}

func (r *AgentRelease) fields() [][2]string {
	f := [][2]string{{"version", r.Version}, {"date", r.Date.UTC().Format(dateForm)}, {"oldest", r.Oldest}, {"min-windows", r.MinWindows}}
	for _, x := range r.Files {
		f = append(f, [2]string{x.System, x.SHA256 + " " + strconv.FormatInt(x.Size, 10) + " " + x.File})
	}
	return f
}

// ParseAgentRelease reads the text. As with every other text, it has exactly one form.
func ParseAgentRelease(text []byte) (*AgentRelease, error) {
	r := &AgentRelease{}
	for i, l := range strings.Split(string(text), "\n") {
		if name, _, ok := strings.Cut(l, ":"); ok && i > len((&AgentRelease{}).fields()) {
			r.Files = append(r.Files, AgentFile{System: name})
		}
	}
	v, err := parse(agentRelease, text, r.fields())
	if err != nil {
		return nil, err
	}
	r.Version, r.Oldest, r.MinWindows = v["version"], v["oldest"], v["min-windows"]
	if r.Date, err = parseDate(v["date"]); err != nil {
		return nil, err
	}
	switch {
	case !versionRe.MatchString(r.Version) || !versionRe.MatchString(r.Oldest):
		return nil, errors.New("the text has a malformed version")
	case !Newer(r.Version, r.Oldest):
		return nil, errors.New("the oldest version that may run isn't an earlier one")
	case !minOSRe.MatchString(r.MinWindows):
		return nil, errors.New("the text has a malformed lowest system")
	case len(r.Files) == 0:
		return nil, errors.New("the text names no file")
	}
	names := map[string]bool{}
	for i := range r.Files {
		f := &r.Files[i]
		p := strings.Split(v[f.System], " ")
		switch {
		case !systemRe.MatchString(f.System) || i > 0 && r.Files[i-1].System >= f.System:
			return nil, errors.New("the systems in the text are malformed or not in order")
		case len(p) != 3 || !hashRe.MatchString(p[0]) || !sizeRe.MatchString(p[1]):
			return nil, fmt.Errorf("the text has a malformed file for %s", f.System)
		case !fileRe.MatchString(p[2]) || strings.Contains(p[2], "..") || names[strings.ToLower(p[2])]:
			return nil, errors.New("the text has an unsafe file name, or one twice")
		}
		names[strings.ToLower(p[2])] = true
		f.SHA256, f.File = p[0], p[2]
		f.Size, _ = strconv.ParseInt(p[1], 10, 64) // sizeRe allows only what fits
	}
	return r, nil
}

// CheckAgent is Check for the agent: the key that counts has signed exactly this text, with this label. So
// neither an app nor a server package passes for an agent, nor the other way round.
//
// Left to the caller: does the device take this version (package update), and has the file this size and checksum?
func (k *Keys) CheckAgent(text []byte, sigs string) (*AgentRelease, error) {
	if !k.Release.complete() || !k.Offline.complete() {
		return nil, ErrNoKeys
	}
	s, err := parseSigs(sigs)
	if err != nil {
		return nil, err
	}
	k.take(s)
	key, err := k.find(s)
	if err != nil {
		return nil, err
	}
	if err := key.Verify(text, s["ed25519"], s["mldsa65"]); err != nil {
		return nil, err
	}
	return ParseAgentRelease(text)
}
