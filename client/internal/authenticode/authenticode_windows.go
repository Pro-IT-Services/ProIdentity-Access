// Package authenticode reads who has signed a program, as Windows sees it.
package authenticode

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Signer asks Windows whether the signature of f is valid (invalid), and gives the company in its certificate, also if it isn't. It doesn't ask whether the
// certificate was revoked, which would fail on computers without internet access. err: nobody can read who it was.
func Signer(f *os.File) (company string, invalid, err error) {
	path, err := windows.UTF16PtrFromString(f.Name())
	if err != nil {
		return "", nil, err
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
	invalid = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	defer func() {
		data.StateAction = windows.WTD_STATEACTION_CLOSE
		_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	}()
	company, err = signerCompany(data.StateData)
	return company, invalid, err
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
	unreadable := errors.New("nobody can read who has signed it")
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
