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
	"unsafe"

	"golang.org/x/sys/windows"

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
	path, err := windows.UTF16PtrFromString(f.Name())
	if err != nil {
		return err
	}
	data := &windows.WinTrustData{
		Size:             uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:         windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE,
		UnionChoice:      windows.WTD_CHOICE_FILE,
		StateAction:      windows.WTD_STATEACTION_VERIFY,
		ProvFlags:        windows.WTD_REVOCATION_CHECK_NONE | windows.WTD_DISABLE_MD2_MD4,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&windows.WinTrustFileInfo{
			Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
			FilePath: path,
			File:     windows.Handle(f.Fd()),
		}),
	}
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	defer func() {
		data.StateAction = windows.WTD_STATEACTION_CLOSE
		_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	}()
	if err != nil {
		err = fmt.Errorf("Windows can't confirm that the installer is signed by %s: %w", company, err)
		if !rootMissing(err) {
			return err
		}
	}
	signer, serr := signerCompany(data.StateData)
	if serr != nil {
		return serr
	}
	if signer != company {
		return fmt.Errorf("the installer is signed by %q, not by %s", signer, company)
	}
	return err
}

var (
	wintrustDLL             = windows.NewLazySystemDLL("wintrust.dll")
	procProvDataFromState   = wintrustDLL.NewProc("WTHelperProvDataFromStateData")
	procProvSignerFromChain = wintrustDLL.NewProc("WTHelperGetProvSignerFromChain")
	procProvCertFromChain   = wintrustDLL.NewProc("WTHelperGetProvCertFromChain")
)

// signerCompany returns the organization in the certificate of the signature that
// WinVerifyTrust has just checked (state), not one read from the file separately.
func signerCompany(state windows.Handle) (string, error) {
	unreadable := errors.New("the installer's signer can't be read")
	prov, _, _ := procProvDataFromState.Call(uintptr(state))
	if prov == 0 {
		return "", unreadable
	}
	signer, _, _ := procProvSignerFromChain.Call(prov, 0, 0, 0)
	if signer == 0 {
		return "", unreadable
	}
	cert, _, _ := procProvCertFromChain.Call(signer, 0) // 0 is the signer's own
	if cert == 0 {
		return "", unreadable
	}
	// The start of CRYPT_PROVIDER_CERT. It's Windows' memory, valid until the
	// state is closed.
	type providerCert struct {
		size    uint32
		context *windows.CertContext
	}
	context := (*(**providerCert)(unsafe.Pointer(&cert))).context
	organization := []byte("2.5.4.10\x00")
	var name [256]uint16
	n := windows.CertGetNameString(context, windows.CERT_NAME_ATTR_TYPE, 0, unsafe.Pointer(&organization[0]), &name[0], uint32(len(name)))
	if n <= 1 {
		return "", unreadable
	}
	return windows.UTF16ToString(name[:n]), nil
}
