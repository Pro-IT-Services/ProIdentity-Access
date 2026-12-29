package proidentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"html"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"proidentity/relsig"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.FromSlash(name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestVersionAndDayOfTheRelease(t *testing.T) {
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(Version) {
		t.Errorf("install-release.sh has the version %q", Version)
	}
	if _, err := time.Parse("2006-01-02", Date); err != nil {
		t.Error(err)
	}
	if !strings.Contains(read(t, "proxmox/proidentity-vm.sh"), "\nrelease_version=\""+Version+"\"\n") {
		t.Errorf("proxmox/proidentity-vm.sh isn't version %s, so new VMs would get another one", Version)
	}
}

// sameKey says whether the install script has the same release key as a program.
func sameKey(scriptKey, scriptID string, k relsig.Public) error {
	if scriptID != k.ID() {
		return fmt.Errorf("the script has the key ID %q, the program %q", scriptID, k.ID())
	}
	if k.ID() == "" { // before the keys are made
		if scriptKey != "" {
			return fmt.Errorf("the script has a key, the program has none")
		}
		return nil
	}
	block, _ := pem.Decode([]byte(scriptKey))
	if block == nil {
		return fmt.Errorf("the script has no key in PEM format")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return err
	}
	if e, ok := key.(ed25519.PublicKey); !ok || !bytes.Equal(e, k.Ed25519) {
		return fmt.Errorf("the script has another key than the program")
	}
	return nil
}

// Installer and updater put a version in place in the same way: beside the old one, and
// then only names change.
func TestInstallerAndUpdaterPutFilesInPlaceAlike(t *testing.T) {
	part := func(name, from, to string) string {
		_, rest, ok := strings.Cut(read(t, name), "\n"+from)
		inside, _, ends := strings.Cut(rest, to)
		if !ok || !ends {
			t.Fatalf("%s has no part from %q to %q", name, from, to)
		}
		return inside
	}
	for from, to := range map[string]string{
		`  rm -rf "$new"`: `> "$new/VERSION"`,
		`  step="placed"`: `mv -f "$unit.new" "$unit"`,
		`  lock="/run/`:   `Nothing was changed." >&2`,
	} {
		installer := strings.ReplaceAll(part("install-release.sh", from, to), "$version", "$latest_version")
		if updater := part("update-release.sh", from, to); installer != updater {
			t.Errorf("after %q the installer has\n%s\nand the updater\n%s", from, installer, updater)
		}
	}
}

// On Proxmox, downloading and checking is the installer's work, and the installer
// comes from the release that this script belongs to.
func TestTheProxmoxScriptLeavesTheCheckToTheInstaller(t *testing.T) {
	script := read(t, "proxmox/proidentity-vm.sh")
	own := regexp.MustCompile(`sha256sum|\btar[ \t]+-|raw\.githubusercontent\.com|api\.github\.com|/main/`)
	if found := own.FindString(script); found != "" {
		t.Errorf("it has %q", found)
	}
	if n := strings.Count(script, "install-release.sh\" -o "); n != 1 || !strings.Contains(script, `"$RELEASE_BASE/v$release_version/install-release.sh"`) {
		t.Errorf("it doesn't load the installer from exactly its own release (%d downloads)", n)
	}
}

// The panel loads its fonts from the server. They are files of their projects with
// these checksums: Fira Sans from mozilla/Fira 4.202, Fira Code from the release 6.2.
func TestFontsOfThePanel(t *testing.T) {
	want := map[string]string{
		"FiraCode-VF.woff2":       "408e876a202f15ea6ee307a70a65cf40ceb222c589a0b17e0a3a371db96dd49f",
		"FiraSans-Regular.woff2":  "0fe48aded097c2a11942a70bfef48510abf875a8e800f43d4007dce8d2a3aebe",
		"FiraSans-Medium.woff2":   "e1aa3f0abca6fd9f7b868c56ab3ec0e0db21222ef50e84fabbf21963c10dd704",
		"FiraSans-SemiBold.woff2": "a68802f9a523c6f43c21ad60a7d64ca5a978b86358a136a60430643fbd0f4b36",
		"FiraSans-Bold.woff2":     "799cc549b16fe25059ffa78c83cc8264f2ce87332c5b9426ff7389a86d2f980f",
	}
	files, _ := filepath.Glob("webui/src/fonts/*")
	if len(files) != len(want) {
		t.Errorf("%d fonts, want %d: %v", len(files), len(want), files)
	}
	css := read(t, "webui/src/index.css")
	for name, sum := range want {
		if got := fmt.Sprintf("%x", sha256.Sum256([]byte(read(t, "webui/src/fonts/"+name)))); got != sum {
			t.Errorf("%s was changed: %s", name, got)
		}
		if !strings.Contains(css, "url('./fonts/"+name+"')") {
			t.Errorf("index.css doesn't use %s", name)
		}
	}
	for _, licence := range []string{"FiraSans", "FiraCode"} {
		if !strings.Contains(read(t, "webui/public/licenses/"+licence+".txt"), "SIL OPEN FONT LICENSE") {
			t.Errorf("the licence of %s is missing", licence)
		}
	}
}

// What a browser would load by itself from another address, in the source of the
// panel and in the built one if it is there.
func TestThePanelLoadsNothingFromOutside(t *testing.T) {
	loads := regexp.MustCompile(`(?i)(<(script|link|img|iframe)[^>]+(src|href)=["']?|url\(["']?|@import\s+["']?)(https?:)?//[^"')\s]+|fonts\.g(oogleapis|static)\.com`)
	for _, bad := range []string{
		`<link href="https://fonts.googleapis.com/css2?family=Fira+Sans" rel="stylesheet" />`,
		`src: url(//example.com/a.woff2)`, `<script src='https://example.com/a.js'>`,
	} {
		if !loads.MatchString(bad) {
			t.Errorf("this isn't found: %s", bad)
		}
	}
	files := []string{"webui/index.html"}
	for _, folder := range []string{"webui/src", "webui/public", "webui/dist", "internal/api/ui/dist"} {
		filepath.WalkDir(folder, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && regexp.MustCompile(`\.(html|css|js|tsx?|svg)$`).MatchString(path) {
				files = append(files, path)
			}
			return nil
		})
	}
	if len(files) < 20 {
		t.Fatalf("found only %v", files)
	}
	for _, name := range files {
		if found := loads.FindString(read(t, name)); found != "" {
			t.Errorf("%s loads %s", name, found)
		}
	}
}

// Docker names the processor only if the file has no value of its own, and the
// installers are checked before they get into the program. go.mod points to the folder
// remote, so it has to be there before the packages are loaded.
func TestDockerfileBuildsForTheRightProcessorAndChecksTheInstallers(t *testing.T) {
	file := strings.ReplaceAll(read(t, "Dockerfile"), "\r\n", "\n")
	for _, arg := range []string{"\nARG TARGETOS\n", "\nARG TARGETARCH\n"} {
		if !strings.Contains(file, arg) {
			t.Errorf("no line %q without a value", strings.TrimSpace(arg))
		}
	}
	source, check, build := strings.Index(file, "\nCOPY . .\n"), strings.Index(file, "\nRUN go run ./tools/installers "), strings.Index(file, " go build ")
	if source < 0 || check < source || build < check {
		t.Error("tools/installers doesn't run between COPY and go build")
	}
	if strings.Index(file, "\nRUN go mod download\n") < source {
		t.Error("go mod download runs before COPY")
	}
}

// instructions are all texts with commands for customers. Those in the folder remote are
// for us.
func instructions(t *testing.T) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "node_modules" || d.Name() == "graphify-out" || d.Name() == "testdata" || d.Name() == "internal" || path == "remote") {
			return filepath.SkipDir
		}
		folder := filepath.ToSlash(filepath.Dir(path))
		if d.Name() == "README.md" || folder == "docs" && strings.HasSuffix(path, ".md") || strings.HasSuffix(path, ".html") && strings.HasPrefix(path, "website") {
			files = append(files, filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil || len(files) < 3 {
		t.Fatalf("found only %v (%v)", files, err)
	}
	return files
}

// The website has the same commands as the guides, which cases.sh and everything.sh run for real. The public source has no website.
func TestTheWebsiteHasTheSameCommandsAsTheGuides(t *testing.T) {
	if _, err := os.Stat("website"); err != nil {
		return
	}
	byHand := strings.ReplaceAll(read(t, "docs/check-by-hand.md"), "\r\n", "\n")
	website := html.UnescapeString(strings.ReplaceAll(read(t, "website/docs.html")+read(t, "website/index.html"), "\r\n", "\n"))
	for _, first := range []string{"sudo -s", "mkdir package"} {
		block := regexp.MustCompile("(?s)\n```sh\n(" + regexp.QuoteMeta(first) + ".*?)```").FindStringSubmatch(byHand)
		if block == nil {
			t.Errorf("docs/check-by-hand.md has no commands that begin with %s", first)
		} else if !strings.Contains(website, strings.TrimSpace(block[1])) {
			t.Errorf("the website has other commands than docs/check-by-hand.md:\n%s", block[1])
		}
	}
	guides := ""
	for _, name := range instructions(t) {
		if strings.HasPrefix(name, "docs/") {
			guides += read(t, name)
		}
	}
	for _, name := range instructions(t) {
		for _, line := range regexp.MustCompile(`curl [^\n<]*/install\.sh \| [^\n<]*`).FindAllString(html.UnescapeString(read(t, name)), -1) {
			if line = strings.TrimSpace(line); strings.HasPrefix(name, "website/") && !strings.Contains(guides, line) {
				t.Errorf("%s has a command that no guide has: %s", name, line)
			}
		}
	}
}

// docker/setup.sh takes over a server from "git clone" only if its Compose files are ours, as they are or were in some release.
func TestComposeFilesAreKnown(t *testing.T) {
	list := read(t, "docker/compose-files.txt")
	for _, name := range []string{"docker-compose.yml", "docker-compose.https.yml", "docker-compose.remote.yml", "docker-compose.outside.yml", "docker-compose.beside.yml"} {
		line := fmt.Sprintf("%x  %s", sha256.Sum256([]byte(strings.ReplaceAll(read(t, "docker/"+name), "\r\n", "\n"))), name)
		if !strings.Contains(list, "\n"+line+"\n") {
			t.Errorf("docker/compose-files.txt needs one more line:\n%s", line)
		}
	}
}

// Each link in the guides leads to a file that is there. In the public source, too, whose top is one folder higher.
func TestTheGuidesLinkToWhatIsThere(t *testing.T) {
	link := regexp.MustCompile(`\]\(([^)#:]+)(#[^)]*)?\)`)
	for _, name := range instructions(t) {
		if !strings.HasSuffix(name, ".md") || strings.HasPrefix(name, "website/") { // that one explains how a link is written
			continue
		}
		for _, m := range link.FindAllStringSubmatch(read(t, name), -1) {
			to := filepath.ToSlash(filepath.Join(filepath.Dir(name), m[1]))
			if to == "../README.md" || strings.HasPrefix(to, "../client/") || strings.HasPrefix(to, "../android/") {
				continue // other repositories
			}
			if _, err := os.Stat(to); err != nil {
				t.Errorf("%s: no %s", name, m[1])
			}
		}
	}
}

// What somebody needs who is stuck, or who believes that more is checked than is.
func TestInstructionsNameWhatPeopleHaveToKnow(t *testing.T) {
	need := map[string][]string{
		"docs/update.md":        {"sudo proidentity update --recover", "docker --go-back", "storage-key decrypt"},
		"docs/check-by-hand.md": {"isn't protected by any of this"},
		"docker/README.md":      {"./up.sh --go-back", "./up.sh --no-build", "What isn't checked"},
		"website/docs.html":     {"/opt/proidentity/update-release.sh --recover", "./up.sh --go-back", "./up.sh --no-build", "protect a Docker server", "macOS 13"},
	}
	if _, err := os.Stat("website"); err != nil { // the public source has none
		delete(need, "website/docs.html")
	}
	for name, words := range need {
		for _, w := range words {
			if !strings.Contains(read(t, name), w) {
				t.Errorf("%s doesn't say %q", name, w)
			}
		}
	}
}

// What an instruction must not do: load a script from main, where one commit is
// enough to change it, or into a folder where every local user can put files.
var forbidden = regexp.MustCompile(`raw\.githubusercontent\.com|(curl|wget)[^\n]*/tmp|sh\s+/tmp/|/(blob|raw)/main/[^\s"]*\.sh`)

func TestInstructionsLoadNoScriptFromMainOrIntoTmp(t *testing.T) {
	for _, bad := range []string{
		"curl -fsSL -o x https://raw.githubusercontent.com/a/b/main/server/install-release.sh",
		"sudo curl -fsSL -o /tmp/update.sh https://example.com/update.sh",
		"sudo sh /tmp/update.sh",
	} {
		if !forbidden.MatchString(bad) {
			t.Errorf("this isn't found: %s", bad)
		}
	}
	for _, name := range instructions(t) {
		if found := forbidden.FindString(read(t, name)); found != "" {
			t.Errorf("%s: %s", name, found)
		}
	}
	scripts, _ := filepath.Glob("website/*.sh")
	if len(scripts) > 0 {
		t.Errorf("scripts belong to the release, not to the website: %v", scripts)
	}
}
