// Command installers puts all app installers that the update feed names into this
// source, before the server is built: every server hands them out itself, no app
// loads them from GitHub. Run it in the server's folder.
//
// It checks the signed texts first, then loads what is missing from the release of
// this source, and compares size and checksum of every file. If anything is wrong,
// it ends with an error, and the build with it.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"proidentity"
	"proidentity/internal/earlierkeys"
	"proidentity/relsig"
)

const (
	feedFolder  = "internal/api/client_updates"
	releaseBase = "https://github.com/Pro-IT-Services/ProIdentity-Access/releases/download"
	maxEntries  = 3 // apps read no more
)

var systems = []string{"windows-amd64", "darwin-arm64"}

func main() {
	base := flag.String("base", os.Getenv("PROIDENTITY_RELEASE_BASE"), "place with a folder v<version> for each release (default "+releaseBase+")")
	from := flag.String("from", proidentity.Version, "version of the release that has the missing files")
	flag.Parse()
	if alone != nil && alone() {
		return
	}
	if *base == "" {
		*base = releaseBase
	}
	earlier, err := earlierkeys.Builtin()
	if err == nil {
		t := &tool{folder: feedFolder, base: *base, from: *from, keys: relsig.Builtin, oldKey: oldKey, earlier: earlier, out: os.Stdout, others: others}
		err = t.run()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\nNothing was built.\n", err)
		os.Exit(1)
	}
}

type tool struct {
	folder, base, from string
	keys               func() *relsig.Keys
	oldKey             string
	earlier            earlierkeys.List
	out                io.Writer
	others             []func(*tool) error
}

// installer is a file with what the signed text says about it.
type installer struct {
	name   string
	size   int64
	sha256 string
}

func (t *tool) run() error {
	// Both feeds first: nothing is loaded for a source that is wrong anyway.
	named := map[string][]installer{}
	for _, system := range systems {
		files, err := t.readFeed(system)
		if err != nil {
			return fmt.Errorf("%s/%s/latest.json: %w", t.folder, system, err)
		}
		named[system] = files
	}
	if err := t.nothingElse(named); err != nil {
		return err
	}
	for _, system := range systems {
		for _, f := range named[system] {
			if err := t.provide(filepath.Join(t.folder, system), f); err != nil {
				return err
			}
		}
	}
	for _, provide := range t.others {
		if err := provide(t); err != nil {
			return err
		}
	}
	return nil
}

// others are for files that not every build has. alone looks only at some of them, if an option says so.
var (
	others []func(*tool) error
	alone  func() bool
)

// feed is latest.json: one release in the format for apps before 0.7.40, and the
// list for all others.
type feed struct {
	Platform  string         `json:"platform"`
	Version   string         `json:"version"`
	FileName  string         `json:"filename"`
	URL       string         `json:"url"`
	SHA256    string         `json:"sha256"`
	Size      int64          `json:"size"`
	Mandatory bool           `json:"mandatory"`
	Signature string         `json:"signature"`
	Releases  []relsig.Entry `json:"releases"`
}

// readFeed checks the feed of one system and returns the files it names.
func (t *tool) readFeed(system string) ([]installer, error) {
	data, err := os.ReadFile(filepath.Join(t.folder, system, "latest.json"))
	if err != nil {
		return nil, err
	}
	var f feed
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	if err := t.checkOldPart(&f, system); err != nil {
		return nil, fmt.Errorf("the part for apps before 0.7.40: %w", err)
	}
	files := []installer{{f.FileName, f.Size, f.SHA256}}

	if len(f.Releases) == 0 || len(f.Releases) > maxEntries {
		return nil, fmt.Errorf("it has %d signed releases, not 1 to %d", len(f.Releases), maxEntries)
	}
	releases := make([]*relsig.Release, len(f.Releases))
	newest := 0
	for i, e := range f.Releases {
		// Which one is the newest, the checks below need to know first.
		if releases[i], err = relsig.ParseRelease(relsig.AppRelease, e.Text); err != nil {
			return nil, err
		}
		if relsig.Newer(releases[i].Version, releases[newest].Version) {
			newest = i
		}
	}
	for i, e := range f.Releases {
		r, err := t.keys().Check(relsig.AppRelease, system, e.Text, e.Sigs)
		if err != nil && i != newest && !errors.Is(err, relsig.ErrNoKeys) {
			r, err = t.earlier.Check(relsig.AppRelease, system, e.Text, e.Sigs)
		}
		if err != nil {
			return nil, fmt.Errorf("version %s: %w", releases[i].Version, err)
		}
		if e.URL != address(system, r.File) {
			return nil, fmt.Errorf("version %s has the address %s, which isn't the one on this server", r.Version, e.URL)
		}
		if i > 0 && slices.ContainsFunc(releases[:i], func(o *relsig.Release) bool { return o.Version == r.Version }) {
			return nil, fmt.Errorf("version %s stands in it twice", r.Version)
		}
		files = append(files, installer{r.File, r.Size, r.SHA256})
	}

	// The bridge can stand in both parts.
	for i := range files {
		for _, other := range files[:i] {
			if files[i].name == other.name && files[i] != other {
				return nil, fmt.Errorf("it names two different files %s", other.name)
			}
		}
	}
	slices.SortFunc(files, func(a, b installer) int { return strings.Compare(a.name, b.name) })
	return slices.Compact(files), nil
}

// address is where the server hands out a file (internal/api/client_updates.go).
func address(system, file string) string { return "/api/v1/client-updates/" + system + "/" + file }

// checkOldPart checks the old signature the way apps before 0.7.40 do.
func (t *tool) checkOldPart(f *feed, system string) error {
	key, err := base64.StdEncoding.DecodeString(t.oldKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("this tool has no old key")
	}
	sig, _ := base64.StdEncoding.DecodeString(f.Signature)
	text := strings.Join([]string{"proidentity-access-update-v1", f.Platform, f.Version, f.FileName,
		f.SHA256, strconv.FormatInt(f.Size, 10), strconv.FormatBool(f.Mandatory)}, "\n")
	switch {
	case !ed25519.Verify(key, []byte(text), sig):
		return errors.New("the signature is missing or wrong")
	case f.Platform != system:
		return fmt.Errorf("it is for %s", f.Platform)
	case f.FileName != filepath.Base(f.FileName) || strings.HasPrefix(f.FileName, "."):
		return fmt.Errorf("unsafe file name %q", f.FileName)
	case f.URL != address(system, f.FileName):
		return fmt.Errorf("the address %s isn't the one on this server", f.URL)
	}
	return nil
}

// nothingElse refuses files that no signed text names: the build puts the whole
// folder into the program.
func (t *tool) nothingElse(named map[string][]installer) error {
	return filepath.WalkDir(t.folder, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(t.folder, path)
		system, name, inside := strings.Cut(filepath.ToSlash(rel), "/")
		switch {
		case rel == "." || d.IsDir() && !inside && slices.Contains(systems, system):
			return nil
		case inside && name == "latest.json",
			slices.ContainsFunc(named[system], func(f installer) bool { return f.name == name }):
			if d.Type().IsRegular() {
				return nil
			}
		}
		return fmt.Errorf("%s lies there, but no signed text names it. Delete it", filepath.ToSlash(path))
	})
}

// provide checks a file, and loads it first if it isn't there.
func (t *tool) provide(folder string, want installer) error {
	path := filepath.Join(folder, want.name)
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := t.load(path, want); err != nil {
			return err
		}
		fmt.Fprintf(t.out, "%s: loaded and checked\n", want.name)
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if err := want.compare(f, io.Discard); err != nil {
		return fmt.Errorf("%s: %w", filepath.ToSlash(path), err)
	}
	fmt.Fprintf(t.out, "%s: checked\n", want.name)
	return nil
}

// compare reads a file, copies it to w and compares it with the signed text. It
// reads one byte more than the text says at most.
func (want installer) compare(r io.Reader, w io.Writer) error {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(h, w), io.LimitReader(r, want.size+1))
	if err != nil {
		return err
	}
	if n != want.size || hex.EncodeToString(h.Sum(nil)) != want.sha256 {
		return errors.New("size or checksum isn't the one in the signed text")
	}
	return nil
}

func (t *tool) load(path string, want installer) (err error) {
	address := fmt.Sprintf("%s/v%s/%s", strings.TrimRight(t.base, "/"), t.from, want.name)
	hint := ""
	if t.from == proidentity.Version {
		hint = " This source is version " + t.from + ". If it is new, it may not be public yet: try again in a few minutes. " +
			"If it is old, its release may have been deleted: git pull brings the newest."
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.RegisterProtocol("file", http.NewFileTransport(http.Dir("/"))) // as in the scripts, for tests
	client := &http.Client{Transport: transport, Timeout: 15 * time.Minute}
	defer client.CloseIdleConnections()
	resp, err := client.Get(address)
	if err != nil {
		return fmt.Errorf("%s can't be loaded: %w.%s", want.name, err, hint)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s isn't at %s (%d).%s", want.name, address, resp.StatusCode, hint)
	}
	part, err := os.CreateTemp("", "installer-")
	if err != nil {
		return err
	}
	defer os.Remove(part.Name())
	defer part.Close()
	if err := want.compare(resp.Body, part); err != nil {
		return fmt.Errorf("%s from %s: %w", want.name, address, err)
	}
	// Only a checked file gets into the source.
	if _, err := part.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return save(path, part)
}

func save(path string, r io.Reader) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if err := errors.Join(err, f.Close()); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}
