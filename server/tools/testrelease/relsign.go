package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"proidentity/internal/testrelease"
	"proidentity/relsig"
)

// signingTool is relsign, which signs the real releases. With -relsign it signs these too,
// with the test keys, and goes through what can happen to them.
type signingTool struct {
	program string
	home    string // keeps bridge, feed and list of earlier keys from one release to the next
	day     time.Time
}

// The situations a release can be signed in. Each is a folder "scripts" of its own, also with
// its YubiKey, the owner's folder and the CA files. They share the server's source beside them.
const (
	normal      = "normal"
	lostYubiKey = "lost-yubikey" // the CA has named another release key
	lostCA      = "lost-ca"      // the same release key with another CA
	bothLost    = "both-lost"    // another CA, and then another release key
)

func newSigningTool(source, home string, day time.Time) (*signingTool, error) {
	home, err := filepath.Abs(home)
	if err != nil {
		return nil, err
	}
	s := &signingTool{program: filepath.Join(home, "relsign-test.exe"), home: home, day: day}
	if _, err := os.Stat(home); os.IsNotExist(err) {
		err := os.CopyFS(filepath.Join(home, normal), os.DirFS(filepath.Join(source, "testdata")))
		for file, empty := range map[string]string{
			"server/internal/earlierkeys/keys.json":                        "[]\n",
			"server/internal/api/client_updates/windows-amd64/latest.json": "{}\n",
			"server/internal/api/client_updates/darwin-arm64/latest.json":  "{}\n",
		} {
			if err == nil {
				path := filepath.Join(home, file)
				os.MkdirAll(filepath.Dir(path), 0o755)
				err = os.WriteFile(path, []byte(empty), 0o644)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	build := exec.Command("go", "build", "-tags", "relsigtest", "-o", s.program, ".")
	build.Dir, build.Stderr = source, os.Stderr
	if err := build.Run(); err != nil {
		return nil, fmt.Errorf("the signing tool in %s: %w", source, err)
	}
	return s, nil
}

const (
	pin        = "12345678\n"
	passphrase = "TEST-OFFL-INEK-EYNO-TSEC-RET2\n" // of the CA in testdata
)

const yubiKey = "yubikey-release.json"

// replaceKeys loses the YubiKey, the CA, and both, after everything that was signed so far,
// and does what the owner does then. It returns the keys after both were lost, and the
// number of the list of keys for the program of this version.
func (s *signingTool) replaceKeys() (release, offline testrelease.Key, number int, err error) {
	after := func(before, situation string) error {
		to := filepath.Join(s.home, situation)
		if err := os.RemoveAll(to); err != nil {
			return err
		}
		return os.CopyFS(to, os.DirFS(filepath.Join(s.home, before)))
	}
	newReleaseKey := func(situation, passphrase string) error {
		os.Remove(filepath.Join(s.home, situation, yubiKey)) // the shop sends a new one
		return s.run(situation, strings.NewReader("ca\n"+passphrase+pin+pin+"\n"), nil, "new-release-key")
	}
	err = after(normal, lostYubiKey)
	if err == nil {
		err = newReleaseKey(lostYubiKey, passphrase)
	}
	if err == nil {
		err = after(normal, lostCA)
	}
	newPassphrase := ""
	if err == nil {
		// The new passphrase is on the screen, and the person types it from the paper.
		in, typed := io.Pipe()
		err = s.run(lostCA, in, func(screen []byte) {
			if m := regexp.MustCompile(`[0-9A-Z]{4}(-[0-9A-Z]{4}){5}`).Find(screen); m != nil && newPassphrase == "" {
				newPassphrase = string(m) + "\n"
				go func() {
					io.WriteString(typed, newPassphrase+"ca\n\n")
					typed.Close()
				}()
			}
		}, "new-ca")
	}
	if err == nil {
		err = after(lostCA, bothLost)
	}
	if err == nil {
		err = newReleaseKey(bothLost, newPassphrase)
	}
	if err != nil {
		return release, offline, 0, err
	}
	next, err1 := s.keys(bothLost)
	own, err2 := s.keys(ownSituation())
	return next.Release, next.Offline, own.Number, errors.Join(err1, err2)
}

type signingKeys struct {
	Number           int
	Release, Offline testrelease.Key
}

func (s *signingTool) keys(situation string) (k signingKeys, err error) {
	data, err := os.ReadFile(filepath.Join(s.home, situation, "keys", "release-keys.json"))
	if err == nil {
		err = json.Unmarshal(data, &k)
	}
	return k, err
}

// screen is what relsign shows. watch sees it while it grows.
type screen struct {
	all   []byte
	watch func(all []byte)
}

func (s *screen) Write(p []byte) (int, error) {
	s.all = append(s.all, p...)
	if s.watch != nil {
		s.watch(s.all)
	}
	return len(p), nil
}

// run starts relsign in a situation.
func (s *signingTool) run(situation string, typed io.Reader, watch func([]byte), args ...string) error {
	cmd, out := exec.Command(s.program, args...), &screen{watch: watch}
	cmd.Dir, cmd.Stdout = filepath.Join(s.home, situation), out
	cmd.Env = append(os.Environ(), "RELSIGN_TEST_YUBIKEY="+filepath.Join(cmd.Dir, yubiKey), "RELSIGN_TEST_DATE="+s.day.Format(time.RFC3339))
	in, err := cmd.StdinPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err == nil {
		go func() {
			io.Copy(in, typed)
			in.Close()
		}()
		err = cmd.Wait()
	}
	if err != nil {
		return fmt.Errorf("relsign %s: %w\n%s", strings.Join(args, " "), err, out.all)
	}
	return nil
}

// ownSituation is the one in which this version is made.
func ownSituation() string {
	if *releaseKey == "release" {
		return normal
	}
	return bothLost
}

// signApps signs the bridge, if that hasn't happened yet, and the apps in folder. It
// puts the feed into the source, with the list of earlier keys and the installers of
// older versions that the feed still names.
func (s *signingTool) signApps(source, folder string) error {
	folder, err := filepath.Abs(folder)
	if err != nil {
		return err
	}
	packages := func(version, macMinOS string) []string {
		name := filepath.Join(folder, "ProIdentity-Access-"+version)
		return []string{"-version", version, "-windows", name + ".msi", "-mac", name + ".pkg", "-mac-min-os", macMinOS}
	}
	if _, err := os.Stat(filepath.Join(s.home, normal, "bridge")); os.IsNotExist(err) {
		if err := s.run(normal, strings.NewReader("yes\n"), nil, append([]string{"bridge", "-old-key", "old-key.txt"}, packages("0.7.40", "12.0")...)...); err != nil {
			return err
		}
	}
	if err := s.run(ownSituation(), strings.NewReader(pin+pin), nil, append([]string{"sign", "apps"}, packages(*version, "13.0")...)...); err != nil {
		return err
	}
	server := filepath.Join(s.home, "server")
	if err := copyFile(filepath.Join(server, "internal/earlierkeys/keys.json"), filepath.Join(source, "internal/earlierkeys/keys.json")); err != nil {
		return err
	}
	for _, system := range []string{"windows-amd64", "darwin-arm64"} {
		data, err := os.ReadFile(filepath.Join(server, "internal/api/client_updates", system, "latest.json"))
		if err != nil {
			return err
		}
		to := filepath.Join(source, "internal", "api", "client_updates", system)
		if err := os.WriteFile(filepath.Join(to, "latest.json"), data, 0o644); err != nil {
			return err
		}
		var feed struct{ Releases []relsig.Entry }
		if err := json.Unmarshal(data, &feed); err != nil {
			return err
		}
		for _, e := range feed.Releases[1:] {
			r, err := relsig.ParseRelease(relsig.AppRelease, e.Text)
			if err != nil {
				return err
			}
			from := filepath.Join(*out, "v"+r.Version, r.File)
			for _, place := range []string{folder, to} {
				if err := copyFile(from, filepath.Join(place, r.File)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// signServer signs the package in every situation, for the same cases as signCases.
func (s *signingTool) signServer(folder, name string, cases map[string]signed) error {
	pkg, err := filepath.Abs(filepath.Join(folder, name))
	if err != nil {
		return err
	}
	var text []byte
	sigs := map[string]string{}
	for _, situation := range []string{normal, lostYubiKey, lostCA, bothLost} {
		if err := s.run(situation, strings.NewReader(pin), nil, "sign", "server", "-version", *version, "-file", pkg+".tar.gz"); err != nil {
			return err
		}
		data, err := os.ReadFile(pkg + ".release.sig")
		if err != nil {
			return err
		}
		sigs[situation] = string(data)
		if text, err = os.ReadFile(pkg + ".release.txt"); err != nil {
			return err
		}
	}
	own := sigs[ownSituation()]
	var apps struct{ Releases []relsig.Entry }
	data, err := os.ReadFile(filepath.Join(s.home, "server/internal/api/client_updates/windows-amd64/latest.json"))
	if err == nil {
		err = json.Unmarshal(data, &apps)
	}
	if err != nil {
		return err
	}
	app := apps.Releases[0]
	for path, c := range map[string]signed{
		name:              {text, own},
		"cases/next":      {text, sigs[lostYubiKey]},
		"cases/new-ca":    {text, sigs[lostCA]},
		"cases/both-new":  {text, sigs[bothLost]},
		"cases/skipped":   {text, sigs[bothLost]}, // relsign makes no difference
		"cases/withdrawn": {text, only(sigs[normal], "key", "ed25519", "mldsa65") + only(sigs[lostYubiKey], "keys-text", "keys-ed25519", "keys-mldsa65", "pub-ed25519", "pub-mldsa65")},
		// Without its signatures, and with those of another text.
		"cases/unsigned-new":    {text, only(sigs[bothLost], "key", "pub-ed25519", "pub-mldsa65")},
		"cases/wrong-signature": {text, only(own, "key", "pub-ed25519", "pub-mldsa65") + only(app.Sigs, "ed25519", "mldsa65")},
		"cases/other-product":   {app.Text, app.Sigs},
	} {
		cases[path] = c
	}
	return nil
}

// only returns the lines of a signature file that have these names.
func only(sigs string, names ...string) (lines string) {
	for l := range strings.Lines(sigs) {
		if name, _, _ := strings.Cut(l, " "); slices.Contains(names, name) {
			lines += l
		}
	}
	return lines
}
