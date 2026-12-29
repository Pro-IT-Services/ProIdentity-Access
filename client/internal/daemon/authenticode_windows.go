//go:build windows

package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"

	"wg-client/internal/authenticode"
	"wg-client/internal/update"
)

// updatePublisher is the company in the certificate our installers are signed
// with. (Its name, because the certificates themselves last only days.) Installed
// apps refuse updates signed in any other name, so if it ever changes, a version
// that accepts both has to come first. build.ps1 checks releases against it.
const updatePublisher = "PRO IT SERVICES s.r.o."

// holdPackage checks a downloaded installer once more and opens it so that nobody
// can change, move or replace it until it's released. Besides the release key's
// signature it needs our company's Windows signature: a second lock, in case the
// release key is ever stolen.
func holdPackage(path, sha256Hex string) (*heldPackage, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("open the installer: %w", err)
	}
	p := &heldPackage{path: path, file: os.NewFile(uintptr(h), path)}
	sum := sha256.New()
	if _, err := io.Copy(sum, p.file); err != nil {
		p.release()
		return nil, fmt.Errorf("read the installer: %w", err)
	}
	if hex.EncodeToString(sum.Sum(nil)) != strings.ToLower(sha256Hex) {
		p.release()
		return nil, errors.New("the installer was changed after the download")
	}
	// Builds for testing have unsigned installers (build.ps1 -SkipSign).
	if !devBuild && update.UnsignedBuild == "" {
		if err := checkInstallerSigner(p.file, updatePublisher); err != nil {
			p.release()
			return nil, err
		}
	}
	return p, nil
}

// checkInstallerSigner is checkSigner, except on a computer that can't judge
// signatures like ours at all, because it doesn't have their root certificate and
// can't download it. There even this program's own signature doesn't hold. Refusing
// every update for that would be for good: the version that repairs it would be
// refused as well. The release key's signature and the checksum have been checked.
func checkInstallerSigner(f *os.File, company string) error {
	err := checkSigner(f, company)
	if !rootMissing(err) || !rootMissing(checkOwnSigner(company)) {
		return err
	}
	log.Printf("warn: update: this computer can't check Windows signatures, going by the release key's alone: %v", err)
	return nil
}

// checkOwnSigner checks this program's own signature (a variable for tests).
var checkOwnSigner = func(company string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	f, err := os.Open(exe)
	if err != nil {
		return err
	}
	defer f.Close()
	return checkSigner(f, company)
}

// rootMissing reports whether a signature is refused only because its
// certificates don't lead to a root this computer knows. Windows says so also if
// they have expired, or if the time stamp's don't lead to one either.
func rootMissing(err error) bool {
	return errors.Is(err, syscall.Errno(windows.CERT_E_CHAINING)) || errors.Is(err, syscall.Errno(windows.CERT_E_UNTRUSTEDROOT))
}

// checkSigner returns nil if f has a valid Windows signature made in the name of
// company. It doesn't ask whether the certificate was revoked, which would fail
// on computers without internet access.
func checkSigner(f *os.File, company string) error {
	signer, err, serr := authenticode.Signer(f)
	if err != nil {
		err = fmt.Errorf("Windows can't confirm that the installer is signed by %s: %w", company, err)
		if !rootMissing(err) {
			return err
		}
	}
	if serr != nil {
		return serr
	}
	if signer != company {
		return fmt.Errorf("the installer is signed by %q, not by %s", signer, company)
	}
	return err
}
