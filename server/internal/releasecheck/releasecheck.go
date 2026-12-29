// Package releasecheck is "proidentity release-check": it checks a server package
// before the scripts install it. It needs no settings and no database.
package releasecheck

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"proidentity"
	"proidentity/relsig"
)

const usage = `Usage: proidentity release-check [--new-key CODE] PACKAGE VERSION SYSTEM TEXT SIGNATURES
       proidentity release-check --version

The first form checks a server package before it is installed, for install-release.sh
and update-release.sh. It ends with 3 if this program doesn't know the key, and with
1 for every other fault. With --new-key it also takes an unknown key, if the key has
this code. The second form shows version, day and keys.
`

// Exit codes. The scripts act on the last one.
const (
	good       = 0
	refused    = 1
	unknownKey = 3
)

// Command runs "proidentity release-check ..." and returns its exit code. keysFile
// keeps the newest list of keys.
func Command(args []string, keys *relsig.Keys, keysFile string, out, problems io.Writer) int {
	if kept, err := os.ReadFile(keysFile); err == nil {
		// A list this program can't check doesn't count, for example one that an
		// earlier offline key signed. A damaged one still withdraws the old key.
		keys.Restore(string(kept))
	}
	newKey := ""
	switch {
	case len(args) == 1 && args[0] == "--supported": // programs before 0.7.40 end with an error
		fmt.Fprintln(out, 1)
		return good
	case len(args) == 1 && args[0] == "--version":
		show(keys, out)
		return good
	case len(args) == 7 && args[0] == "--new-key" && args[1] != "":
		newKey, args = args[1], args[2:]
	case len(args) != 5:
		fmt.Fprint(problems, usage)
		return refused
	}

	before := keys.Kept()
	err := check(keys, newKey, args[0], args[1], args[2], args[3], args[4])
	// Also if the package is refused: the list may withdraw the very key it has.
	if kept := keys.Kept(); kept != before {
		if err := writeFile(keysFile, kept); err != nil {
			fmt.Fprintf(problems, "ERROR: the new list of keys can't be kept: %v\n", err)
			return refused
		}
	}
	switch {
	case err == nil:
		return good
	case errors.Is(err, relsig.ErrUnknownKey):
		return unknownKey // the script explains it
	}
	fmt.Fprintf(problems, "ERROR: %v.\n", err)
	return refused
}

// KeysFile is release-keys.txt in the folder of the installation.
func KeysFile() string {
	program, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(program), "..", "release-keys.txt")
}

func show(keys *relsig.Keys, out io.Writer) {
	code := func(p relsig.Public) string {
		if c := relsig.ShortCode(p.ID()); c != "" {
			return c
		}
		return "none, this program accepts no release"
	}
	release, number := keys.Current()
	fmt.Fprintf(out, "Version: %s\nDate: %s\nRelease key: %s\nOffline key: %s\nKey list: %d\n",
		proidentity.Version, proidentity.Date, code(release), code(keys.Offline), number)
	if keys.Damaged() {
		fmt.Fprintln(out, "This list is damaged. The key counts only after a package has brought the list again.")
	}
}

// check returns why a package may not be installed. newKey is the code of a
// key that a person has confirmed, or "".
func check(keys *relsig.Keys, newKey, file, version, system, textFile, sigsFile string) error {
	text, err := os.ReadFile(textFile)
	if err != nil {
		return err
	}
	sigs, err := os.ReadFile(sigsFile)
	if err != nil {
		return err
	}
	r, err := keys.Check(relsig.ServerRelease, system, text, string(sigs))
	if newKey != "" {
		// Known or not, it must be the key that the person was told.
		signer := relsig.Public{Ed25519: sigsValue(string(sigs), "pub-ed25519"), MLDSA65: sigsValue(string(sigs), "pub-mldsa65")}
		switch {
		case signer.ID() == "":
			return errors.New("the signature file doesn't name the key that signed the package")
		case relsig.ShortCode(signer.ID()) != plainCode(newKey):
			return errors.New("the package isn't signed with the key that has this code")
		case errors.Is(err, relsig.ErrUnknownKey):
			confirmed := &relsig.Keys{Release: signer, Offline: keys.Offline}
			if r, err = confirmed.Check(relsig.ServerRelease, system, text, string(sigs)); errors.Is(err, relsig.ErrUnknownKey) {
				return errors.New("the signature file names two different keys")
			}
		}
	}
	if err != nil {
		return err
	}
	if r.Version != version {
		return fmt.Errorf("the package is version %s, not %s", r.Version, version)
	}
	if r.File != filepath.Base(file) {
		return fmt.Errorf("the signature is for the file %s", r.File)
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if size != r.Size || hex.EncodeToString(h.Sum(nil)) != r.SHA256 {
		return errors.New("the package is damaged or was changed: it has another size or checksum than the signed one")
	}
	return nil
}

// sigsValue returns an entry of a signature file. Whether the file is in order,
// also that no entry stands twice, is what relsig checks.
func sigsValue(sigs, name string) []byte {
	for l := range strings.SplitSeq(sigs, "\n") {
		if value, ok := strings.CutPrefix(l, name+" "); ok {
			b, _ := base64.StdEncoding.DecodeString(value)
			return b
		}
	}
	return nil
}

// plainCode returns a short code as relsig writes it, however a person typed it.
func plainCode(typed string) string {
	c := strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1").Replace(strings.ToUpper(typed))
	if len(c) != 16 {
		return ""
	}
	return c[:4] + "-" + c[4:8] + "-" + c[8:12] + "-" + c[12:]
}

// writeFile replaces a file in one step, so there is never half of one.
func writeFile(path, text string) error {
	part := path + ".new"
	if err := os.WriteFile(part, []byte(text), 0o644); err != nil {
		return err
	}
	return os.Rename(part, path)
}
