// Command testrelease makes a complete server release from this source, signed
// with the public test keys: package, text, signatures, scripts and app installers,
// as the release build does it with the real ones. cases.sh installs and updates
// with them. Run it in the server's folder:
//
//	go run ./tools/testrelease -version 0.7.90 -out /tmp/releases
//
// Its programs are built with the tag relsigtest. A real server refuses them, and
// they refuse real releases.
//
// With -relsign FOLDER, the source of the signing tool, that tool signs instead of
// this one: bridge, apps and server package, also after a lost YubiKey, a lost CA, and
// both. Then "next-release" and "next-offline" are the keys that it has made after both
// were lost. Make the versions in their order, into the same folder.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"proidentity/internal/testrelease"
	"proidentity/relsig"
)

const system = "linux-amd64"

var (
	version    = flag.String("version", "", "version of the release")
	date       = flag.String("date", time.Now().UTC().Format("2006-01-02"), "its day")
	out        = flag.String("out", "", "folder that gets the folder v<version> and the file latest")
	releaseKey = flag.String("release-key", "release", "release key in program and scripts: a name in relsig/testdata/keys.json")
	offlineKey = flag.String("offline-key", "offline", "offline key in the program")
	installers = flag.String("installers", "", "folder with real app installers of any version. Without it they are short texts")
	agents     = flag.Bool("agents", false, "the package has a folder agents: the one that lies in this source, or only a short text")
	tags       = flag.String("tags", "", "more build tags for the program, separated by commas")
	toolchain  = flag.String("toolchain", "", "Go version for the program, for example go1.27.5")
	sourceOnly = flag.Bool("source-only", false, "make only the source of the release, in v<version>/source")
	relsign    = flag.String("relsign", "", "folder with the source of the signing tool, which signs then")
	packerID   = flag.Int("packer", 1000, "user ID of the person who packs")
)

func main() {
	log.SetFlags(0)
	flag.Parse()
	if *version == "" || *out == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(); err != nil {
		log.Fatalf("ERROR: %v", err)
	}
}

func run() error {
	keys, err := testrelease.Keys()
	if err != nil {
		return err
	}
	day, err := time.Parse("2006-01-02", *date)
	if err != nil {
		return err
	}
	day = day.Add(9 * time.Hour)
	folder := filepath.Join(*out, "v"+*version)
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	// What gets into the program and the scripts: public halves, and the number of their list.
	public, number := maps.Clone(keys), 0
	var tool *signingTool
	if *relsign != "" {
		if tool, err = newSigningTool(*relsign, filepath.Join(*out, "relsign"), day); err != nil {
			return err
		}
		if public["next-release"], public["next-offline"], number, err = tool.replaceKeys(); err != nil {
			return err
		}
	}
	// The code that a person types after --recover.
	if err := os.WriteFile(filepath.Join(folder, "next-code"), []byte(public["next-release"].Code+"\n"), 0o644); err != nil {
		return err
	}
	source := filepath.Join(folder, "source")
	if !*sourceOnly {
		if source, err = os.MkdirTemp("", "testrelease-"); err != nil {
			return err
		}
		defer os.RemoveAll(source)
	}
	if err := copySource(source); err != nil {
		return err
	}
	if err := prepare(source, public, number); err != nil {
		return err
	}
	if err := writeApps(source, folder, keys[*releaseKey], day); err != nil {
		return err
	}
	if tool != nil {
		if err := tool.signApps(source, folder); err != nil {
			return err
		}
	}
	if *agents {
		if err := bringAgents(source, folder); err != nil {
			return err
		}
	}
	for as, name := range map[string]string{"install.sh": "install-release.sh", "install-release.sh": "install-release.sh", "update-release.sh": "update-release.sh", "proidentity-vm.sh": "proxmox/proidentity-vm.sh"} {
		if err := copyFile(filepath.Join(source, name), filepath.Join(folder, as)); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(*out, "latest"), []byte(*version+"\n"), 0o644); err != nil || *sourceOnly {
		return err
	}

	pkg, err := pack(source, day)
	if err != nil {
		return err
	}
	name := "ProIdentity-Access-Server-" + *version + "-" + system
	sum := sha256.Sum256(pkg)
	if err := os.WriteFile(filepath.Join(folder, name+".tar.gz"), pkg, 0o644); err != nil {
		return err
	}
	// Updaters before 0.7.40 read this one.
	sums := fmt.Sprintf("%x  %s.tar.gz\r\n", sum, name)
	if err := os.WriteFile(filepath.Join(folder, "ProIdentity-Access-"+*version+"-SHA256SUMS.txt"), []byte(sums), 0o644); err != nil {
		return err
	}
	cases, err := signCases(name, pkg, keys, day)
	if err == nil && tool != nil {
		err = tool.signServer(folder, name, cases)
	}
	if err == nil {
		err = os.MkdirAll(filepath.Join(folder, "cases"), 0o755)
	}
	for path, c := range cases {
		if err == nil {
			err = os.WriteFile(filepath.Join(folder, path+".release.txt"), c.text, 0o644)
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(folder, path+".release.sig"), []byte(c.sigs), 0o644)
		}
	}
	return err
}

type signed struct {
	text []byte
	sigs string
}

// signCases returns text and signatures of the package, and for the folder cases others for
// the same package, each with one thing different. With the signing tool only the case
// other-system stays, because relsign doesn't sign for other systems.
func signCases(name string, pkg []byte, keys map[string]testrelease.Key, day time.Time) (map[string]signed, error) {
	release := testrelease.Describe(relsig.ServerRelease, system, *version, name+".tar.gz", pkg, day)
	arm, app := release, release
	arm.System = "linux-arm64"
	app.Label, app.MinOS = relsig.AppRelease, "13.0"

	key, first, next := keys[*releaseKey], keys["release"], keys["next-release"]
	list := func(offline string) string { return keys[offline].List(1, day, next) }
	cases := map[string]signed{}
	for path, c := range map[string]struct {
		relsig.Release
		sigs func(text []byte) string
	}{
		name: {release, func(t []byte) string { return key.Sign(t) + key.PublicLines() }},
		// New key in the ordinary way, and the old one after it.
		"cases/next":      {release, func(t []byte) string { return next.Sign(t) + list("offline") }},
		"cases/withdrawn": {release, func(t []byte) string { return first.Sign(t) + list("offline") }},
		// The CA is another one, but the release key is the known one.
		"cases/new-ca": {release, func(t []byte) string { return first.Sign(t) + keys["next-offline"].List(2, day, first) }},
		// Both ways to an unknown key: both keys new, or a skipped offline key.
		"cases/both-new":        {release, func(t []byte) string { return next.Sign(t) + next.PublicLines() }},
		"cases/skipped":         {release, func(t []byte) string { return next.Sign(t) + list("next-offline") }},
		"cases/unsigned-new":    {release, func(t []byte) string { return "key " + next.ID + "\n" + next.PublicLines() }},
		"cases/wrong-signature": {release, func(t []byte) string { return key.Sign(append(t, ' ')) + key.PublicLines() }},
		"cases/other-system":    {arm, func(t []byte) string { return key.Sign(t) + key.PublicLines() }},
		"cases/other-product":   {app, func(t []byte) string { return key.Sign(t) + key.PublicLines() }},
	} {
		text, err := c.Release.Text()
		if err != nil {
			return nil, err
		}
		cases[path] = signed{text, c.sigs(text)}
	}
	return cases, nil
}

// copySource copies the files that git knows, as the release build exports them,
// and the built panel if there is one.
func copySource(to string) error {
	list, err := exec.Command("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard").Output()
	if err != nil {
		return fmt.Errorf("git: %w", err)
	}
	for _, name := range strings.Split(strings.TrimRight(string(list), "\x00"), "\x00") {
		if strings.HasPrefix(name, "graphify-out/") {
			continue
		}
		if err := copyFile(name, filepath.Join(to, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return filepath.WalkDir("internal/api/ui/dist", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		return copyFile(path, filepath.Join(to, path))
	})
}

// bringAgents: the programs lie beside the package, and in an exported source only the text and its signatures.
func bringAgents(source, folder string) error {
	files, _ := filepath.Glob("agents/*")
	if len(files) == 0 {
		to := filepath.Join(source, "agents", "agent-"+*version+".txt")
		return errors.Join(os.MkdirAll(filepath.Dir(to), 0o755), os.WriteFile(to, []byte("agent of "+*version+"\n"), 0o644))
	}
	for _, f := range files {
		signed := strings.HasPrefix(filepath.Base(f), "release.")
		if signed || !*sourceOnly {
			if err := copyFile(f, filepath.Join(source, "agents", filepath.Base(f))); err != nil {
				return err
			}
		}
		if !signed {
			if err := copyFile(f, filepath.Join(folder, filepath.Base(f))); err != nil {
				return err
			}
		}
	}
	return nil
}

func copyFile(from, to string) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	return os.WriteFile(to, data, 0o755)
}

// prepare writes version, day and keys into the source, as "release.ps1 prepare" does.
func prepare(source string, keys map[string]testrelease.Key, number int) error {
	key, offline := keys[*releaseKey], keys[*offlineKey]
	der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(key.Ed25519))
	if err != nil {
		return err
	}
	inPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	b64 := base64.StdEncoding.EncodeToString
	public := map[string]string{"releaseEd25519 ": b64(key.Ed25519), "releaseMLDSA65 ": b64(key.MLDSA65), "offlineEd25519 ": b64(offline.Ed25519), "offlineMLDSA65 ": b64(offline.MLDSA65)}
	for file, values := range map[string]map[string]string{
		"install-release.sh":               {"release_version": *version, "release_date": *date, "release_key": inPEM, "release_key_id": key.ID},
		"proxmox/proidentity-vm.sh":        {"release_version": *version},
		"relsig/keys_relsigtest.go":        public,
		"remote/relsig/keys_relsigtest.go": public,
	} {
		path := filepath.Join(source, filepath.FromSlash(file))
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) && strings.HasPrefix(file, "remote/") {
			continue // the public source has nothing of it
		}
		if err != nil {
			return err
		}
		text := string(data)
		for name, value := range values {
			line := regexp.MustCompile(`(?m)^(\s*` + name + `=\s*)"[^"]*"`)
			if len(line.FindAllString(text, -1)) != 1 {
				return fmt.Errorf("%s doesn't have %s once", file, name)
			}
			text = line.ReplaceAllString(text, `${1}"`+value+`"`)
		}
		text = regexp.MustCompile(`(keysNumber\s*=\s*)\d+`).ReplaceAllString(text, fmt.Sprintf("${1}%d", number))
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			return err
		}
	}
	return nil
}

// writeApps makes app installers and the signed feed that names them: the bridge
// 0.7.40 and an app of this version. In the exported source the installers are
// missing, as in the public one.
func writeApps(source, folder string, key testrelease.Key, day time.Time) error {
	for system, ext := range map[string]string{"windows-amd64": ".msi", "darwin-arm64": ".pkg"} {
		content := func(name string) ([]byte, error) {
			if *installers == "" {
				return []byte("test installer " + name + "\n"), nil
			}
			found, _ := filepath.Glob(filepath.Join(*installers, "*"+ext))
			if len(found) == 0 {
				return nil, fmt.Errorf("no %s in %s", ext, *installers)
			}
			data, err := os.ReadFile(found[0])
			return append(data, name...), err // so that no two are the same
		}
		releases := map[string]relsig.Release{}
		for _, v := range []string{"0.7.40", *version} {
			name := "ProIdentity-Access-" + v + ext
			data, err := content(name)
			if err != nil {
				return err
			}
			releases[v] = testrelease.Describe(relsig.AppRelease, system, v, name, data, day)
			if err := os.WriteFile(filepath.Join(folder, name), data, 0o644); err != nil {
				return err
			}
			if !*sourceOnly {
				if err := os.WriteFile(filepath.Join(source, "internal", "api", "client_updates", system, name), data, 0o644); err != nil {
					return err
				}
			}
		}
		entry, err := key.Entry(releases[*version])
		if err != nil {
			return err
		}
		feed, err := testrelease.Feed(releases["0.7.40"], []relsig.Entry{entry})
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(source, "internal", "api", "client_updates", system, "latest.json"), feed, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// pack checks the installers, builds the program and returns the package. Like the
// real one it has wide open rights and the packer's user ID.
func pack(source string, day time.Time) ([]byte, error) {
	program := filepath.Join(source, "proidentity-test")
	steps := [][]string{
		{"go", "run", "-tags", "relsigtest", "./tools/installers"},
		{"go", "build", "-tags", strings.TrimRight("relsigtest,"+*tags, ","), "-trimpath", "-ldflags=-s -w", "-o", program, "./cmd/server"},
	}
	for i, step := range steps {
		cmd := exec.Command(step[0], step[1:]...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = source, os.Stdout, os.Stderr
		cmd.Env = os.Environ()
		if i == 1 {
			cmd.Env = append(cmd.Env, "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
			if *toolchain != "" {
				cmd.Env = append(cmd.Env, "GOTOOLCHAIN="+*toolchain)
			}
		}
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("%s: %w", strings.Join(step, " "), err)
		}
	}

	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	t := tar.NewWriter(z)
	add := func(name string, data []byte) error {
		h := &tar.Header{Name: "./" + name, Size: int64(len(data)), Mode: 0o666, Uid: *packerID, Gid: *packerID, ModTime: day, Typeflag: tar.TypeReg}
		if strings.HasSuffix(h.Name, "/") {
			h.Typeflag, h.Mode = tar.TypeDir, 0o777
		}
		if err := t.WriteHeader(h); err != nil {
			return err
		}
		_, err := t.Write(data)
		return err
	}
	files := []string{"config.example.yaml", "LICENSE", "install-release.sh", "update-release.sh", "systemd/proidentity.service", "proxmox/proidentity-vm.sh", "proxmox/README.md", "Dockerfile", "THIRD-PARTY-NOTICES.txt"}
	for _, folder := range []string{"migrations", "docker"} {
		found, err := os.ReadDir(filepath.Join(source, folder))
		if err != nil || len(found) == 0 {
			return nil, fmt.Errorf("nothing in %s (%v)", folder, err)
		}
		for _, f := range found {
			if !f.IsDir() && !strings.HasPrefix(f.Name(), "deploy-test.") {
				files = append(files, folder+"/"+f.Name())
			}
		}
	}
	for _, folder := range []string{"", "bin/", "migrations/", "docker/", "systemd/", "proxmox/"} {
		if err := add(folder, nil); err != nil {
			return nil, err
		}
	}
	for _, name := range files {
		data, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			return nil, err
		}
		if err := add(name, data); err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(program)
	if err != nil {
		return nil, err
	}
	if err := add("bin/proidentity", data); err != nil {
		return nil, err
	}
	if *agents {
		if err := add("agents/", nil); err != nil {
			return nil, err
		}
		files, err := filepath.Glob(filepath.Join(source, "agents", "*"))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err == nil {
				err = add("agents/"+filepath.Base(f), data)
			}
			if err != nil {
				return nil, err
			}
		}
	}
	if err := t.Close(); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
