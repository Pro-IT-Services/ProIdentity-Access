//go:build windows

package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"

	"wg-client/internal/update"
)

// wintun.dll, which this package embeds, has a genuine signature by another
// company: what a certificate thief, or anyone with a certificate of their own,
// would have.
const (
	signedFile    = "wintun_amd64.dll"
	signedCompany = "WireGuard LLC"
)

func openForTest(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestSignerIsCheckedByCompany(t *testing.T) {
	if err := checkSigner(openForTest(t, signedFile), signedCompany); err != nil {
		t.Fatalf("a valid signature is refused: %v", err)
	}
	err := checkSigner(openForTest(t, signedFile), updatePublisher)
	if err == nil || !strings.Contains(err.Error(), signedCompany) {
		t.Fatalf("signed by someone else: %v", err)
	}

	data, err := os.ReadFile(signedFile)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	data[len(data)/2] ^= 1
	changed, unsigned := filepath.Join(dir, "changed.dll"), filepath.Join(dir, "unsigned.msi")
	os.WriteFile(changed, data, 0o600)
	os.WriteFile(unsigned, []byte("installer"), 0o600)
	for _, path := range []string{changed, unsigned} {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkSigner(f, signedCompany); err == nil {
			t.Errorf("%s accepted", filepath.Base(path))
		}
		f.Close()
	}
}

// Files signed by an "Example Company" whose root certificate no computer has,
// with a certificate that has expired since, as ours do after days. The second one
// brings the unknown root along and has a time stamp.
var signedWithoutRoot = []string{"testdata/signed-no-chain.cab", "testdata/signed-unknown-root.cab"}

const exampleCompany = "Example Company"

func ownSigner(t *testing.T, err error) {
	t.Helper()
	orig := checkOwnSigner
	checkOwnSigner = func(string) error { return err }
	t.Cleanup(func() { checkOwnSigner = orig })
}

// A computer without the root certificate can't confirm this program's signature
// either. Updates have to go on there.
func TestInstallerIsAcceptedWhereNoSignatureCanBeChecked(t *testing.T) {
	for _, path := range signedWithoutRoot {
		t.Run(filepath.Base(path), func(t *testing.T) {
			f := openForTest(t, path)
			err := checkSigner(f, exampleCompany)
			if !rootMissing(err) {
				t.Fatal(err)
			}
			// The test program has no signature, which is no reason to do without.
			if checkInstallerSigner(f, exampleCompany) == nil {
				t.Error("accepted by a program without a signature")
			}
			ownSigner(t, nil)
			if checkInstallerSigner(f, exampleCompany) == nil {
				t.Error("accepted although this computer can check signatures")
			}
			ownSigner(t, err)
			if err := checkInstallerSigner(f, exampleCompany); err != nil {
				t.Error(err)
			}
		})
	}
}

// Whatever can be told without the root certificate still counts.
func TestInstallerIsRefusedForAnythingButTheRoot(t *testing.T) {
	ownSigner(t, syscall.Errno(windows.CERT_E_CHAINING))
	for _, path := range signedWithoutRoot {
		err := checkInstallerSigner(openForTest(t, path), updatePublisher)
		if err == nil || !strings.Contains(err.Error(), exampleCompany) {
			t.Errorf("%s: signed by someone else: %v", path, err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		data[100] ^= 1 // in the packed file, before the signature
		changed := filepath.Join(t.TempDir(), "changed.cab")
		os.WriteFile(changed, data, 0o600)
		f, err := os.Open(changed)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkInstallerSigner(f, exampleCompany); err == nil {
			t.Errorf("%s: accepted after a change", path)
		}
		f.Close()
	}
	if checkInstallerSigner(openForTest(t, signedFile), updatePublisher) == nil {
		t.Error("another company's valid signature accepted")
	}
	if checkInstallerSigner(openForTest(t, "authenticode_windows_test.go"), updatePublisher) == nil {
		t.Error("a file without a signature accepted")
	}
}

// With a released, signed installer: PI_SIGNED_MSI=<path> go test -run ReleasedInstaller
func TestReleasedInstallerIsAccepted(t *testing.T) {
	path := os.Getenv("PI_SIGNED_MSI")
	if path == "" {
		t.Skip("set PI_SIGNED_MSI to a released installer")
	}
	if err := checkSigner(openForTest(t, path), updatePublisher); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseBuildsNeedASignedInstaller(t *testing.T) {
	origDev, origUnsigned := devBuild, update.UnsignedBuild
	defer func() { devBuild, update.UnsignedBuild = origDev, origUnsigned }()
	path := filepath.Join(t.TempDir(), "test.msi")
	os.WriteFile(path, []byte("installer"), 0o600)
	sum := sha256.Sum256([]byte("installer"))

	accepted := func() bool {
		p, err := holdPackage(path, hex.EncodeToString(sum[:]))
		if err != nil {
			return false
		}
		p.release()
		return true
	}
	devBuild, update.UnsignedBuild = false, ""
	if accepted() {
		t.Error("a release build accepts an unsigned installer")
	}
	update.UnsignedBuild = "true"
	if !accepted() {
		t.Error("a -SkipSign build refuses its own kind of installer")
	}
	devBuild, update.UnsignedBuild = true, ""
	if !accepted() {
		t.Error("a development build needs a signed installer")
	}
}

func TestHeldInstallerCannotBeChanged(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pkg-1")
	os.Mkdir(dir, 0o700)
	path := filepath.Join(dir, "test.msi")
	os.WriteFile(path, []byte("installer"), 0o600)
	sum := sha256.Sum256([]byte("installer"))
	if _, err := holdPackage(path, strings.Repeat("0", 64)); err == nil {
		t.Fatal("changed after the download, and still accepted")
	}
	p, err := holdPackage(path, hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
		f.Close()
		t.Error("it can be written to")
	}
	if err := os.Rename(path, path+".old"); err == nil {
		t.Error("it can be replaced")
	}
	if err := os.Rename(dir, dir+".old"); err == nil {
		t.Error("its folder can be replaced")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "installer" {
		t.Errorf("msiexec couldn't read it: %v", err)
	}
	p.release()
	if err := os.Remove(path); err != nil {
		t.Errorf("still held after release: %v", err)
	}
}
