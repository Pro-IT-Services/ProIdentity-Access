// Package winkey reaches a security key through webauthn.dll, the only way for a Windows
// program without admin rights. Windows shows its own window and asks for the PIN itself. We
// never see it. Tried with a real key in step 0.
package winkey

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"proidentity/remote/approval"
	"proidentity/remote/fido"
	"proidentity/remote/securitykey"
	"proidentity/remote/text"
)

// The structures of webauthn.h, up to the version we use. The stand-in test compares
// them with Microsoft's own header.
type (
	rpInfo struct {
		Version        uint32
		ID, Name, Icon *uint16
	}
	userInfo struct {
		Version, IDLen          uint32
		ID                      *byte
		Name, Icon, DisplayName *uint16
	}
	clientData struct {
		Version, Len uint32
		Data         *byte
		HashAlg      *uint16
	}
	coseParam struct {
		Version uint32
		Type    *uint16
		Alg     int32
	}
	coseParams struct {
		Count  uint32
		Params *coseParam
	}
	credential struct {
		Version, IDLen uint32
		ID             *byte
		Type           *uint16
	}
	credentials struct {
		Count uint32
		List  *credential
	}
	credentialEx struct {
		Version, IDLen uint32
		ID             *byte
		Type           *uint16
		Transports     uint32
	}
	credentialList struct {
		Count uint32
		List  **credentialEx
	}
	extension struct {
		ID   *uint16
		Len  uint32
		Data unsafe.Pointer
	}
	extensions struct {
		Count uint32
		List  *extension
	}
	credProtect struct {
		Level   uint32
		Require int32
	}
	salt struct {
		FirstLen  uint32
		First     *byte
		SecondLen uint32
		Second    *byte
	}
	saltValues struct {
		Global       *salt
		PerCredCount uint32
		PerCred      unsafe.Pointer
	}

	makeOptions struct {
		Version, Timeout uint32
		Credentials      credentials
		Extensions       extensions
		Attachment       uint32
		RequireResident  int32
		UserVerification uint32
		Attestation      uint32
		Flags            uint32
		Cancellation     *windows.GUID   // from version 2
		Exclude          *credentialList // 3
		Enterprise       uint32          // 4
		LargeBlob        uint32
		PreferResident   int32
		InPrivate        int32          // 5
		EnablePRF        int32          // 6
		LinkedDevice     unsafe.Pointer // 7
		JSONLen          uint32
		JSON             *byte
		PRFEval          *salt // 8
		HintCount        uint32
		Hints            **uint16
		ThirdParty       int32
	}
	assertOptions struct {
		Version, Timeout uint32
		Credentials      credentials
		Extensions       extensions
		Attachment       uint32
		UserVerification uint32
		Flags            uint32
		U2FAppID         *uint16 // from version 2
		UsedU2F          *int32
		Cancellation     *windows.GUID   // 3
		Allow            *credentialList // 4
		LargeBlobOp      uint32          // 5
		LargeBlobLen     uint32
		LargeBlob        *byte
		Salts            *saltValues // 6
		InPrivate        int32
		LinkedDevice     unsafe.Pointer // 7
		AutoFill         int32
		JSONLen          uint32
		JSON             *byte
		HintCount        uint32 // 8
		Hints            **uint16
	}

	attestation struct {
		Version                      uint32
		Format                       *uint16
		AuthDataLen                  uint32
		AuthData                     *byte
		StatementLen                 uint32
		Statement                    *byte
		DecodeType                   uint32
		Decode                       unsafe.Pointer
		ObjectLen                    uint32
		Object                       *byte
		CredentialLen                uint32
		Credential                   *byte
		Extensions                   extensions // from version 2
		Transport                    uint32     // 3
		Enterprise, Blob, StoredOnIt int32      // 4
	}
	assertion struct {
		Version         uint32
		AuthDataLen     uint32
		AuthData        *byte
		SignatureLen    uint32
		Signature       *byte
		Credential      credential
		UserIDLen       uint32
		UserID          *byte
		Extensions      extensions // from version 2
		LargeBlobLen    uint32
		LargeBlob       *byte
		LargeBlobStatus uint32
		Secret          *salt  // 3
		Transport       uint32 // 4
	}
)

const (
	crossPlatform  = 2          // a separate key, not the computer itself
	uvRequired     = 1          // always PIN or fingerprint
	attestDirect   = 3          // give us the maker's proof
	rawSalt        = 0x00100000 // WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG
	usb, nfc       = 1, 2
	minAPI         = 4 // the first version that returns secrets, says webauthn.h
	limit          = 2 * time.Minute
	maxResultBytes = 1 << 16
)

// Key is the security key as Windows shows it.
type Key struct {
	// API is the version of webauthn.dll.
	API uint32
	// Timeout for one dialog. Windows treats it as a hint.
	Timeout time.Duration

	makeCredential, getAssertion, freeAttestation, freeAssertion *windows.LazyProc
	cancellationID, cancel                                       *windows.LazyProc

	forgetRawSalt bool // only for the test that shows what the flag is for
}

// Open loads webauthn.dll, only from the system folder. It shows nothing and does
// not touch any key.
func Open() (*Key, error) { return open(windows.NewLazySystemDLL("webauthn.dll")) }

func open(dll *windows.LazyDLL) (*Key, error) {
	version := dll.NewProc("WebAuthNGetApiVersionNumber")
	if err := version.Find(); err != nil {
		return nil, fmt.Errorf("this Windows has no support for security keys: %w", err)
	}
	k := &Key{
		Timeout:         limit,
		makeCredential:  dll.NewProc("WebAuthNAuthenticatorMakeCredential"),
		getAssertion:    dll.NewProc("WebAuthNAuthenticatorGetAssertion"),
		freeAttestation: dll.NewProc("WebAuthNFreeCredentialAttestation"),
		freeAssertion:   dll.NewProc("WebAuthNFreeAssertion"),
		cancellationID:  dll.NewProc("WebAuthNGetCancellationId"),
		cancel:          dll.NewProc("WebAuthNCancelCurrentOperation"),
	}
	r, _, _ := version.Call()
	k.API = uint32(r)
	for _, p := range []*windows.LazyProc{k.makeCredential, k.getAssertion, k.freeAttestation, k.freeAssertion, k.cancellationID, k.cancel} {
		if err := p.Find(); err != nil {
			return nil, err
		}
	}
	if k.API < minAPI {
		return nil, fmt.Errorf("webauthn.dll has version %d, at least %d is needed", k.API, minAPI)
	}
	return k, nil
}

func wide(s string) *uint16 {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		panic(err) // a NUL in one of our own constants
	}
	return p
}

var publicKey = wide("public-key")

func list(ids [][]byte) *credentialList {
	if len(ids) == 0 {
		return nil
	}
	l := make([]*credentialEx, len(ids))
	for i, id := range ids {
		l[i] = &credentialEx{Version: 1, IDLen: uint32(len(id)), ID: &id[0], Type: publicKey, Transports: usb | nfc}
	}
	return &credentialList{uint32(len(l)), &l[0]}
}

// client passes OUR text as "client data". Windows only hashes it. The field is
// called JSON, but OpenSSH has been passing other data here for years.
func client(text []byte) *clientData {
	return &clientData{1, uint32(len(text)), &text[0], wide("SHA-256")}
}

func securityKeyHint() (uint32, **uint16) {
	h := []*uint16{wide("security-key")} // so Windows doesn't offer a phone first
	return 1, &h[0]
}

// ours finds a window of this program. Windows' own window then lies in front of it, and never
// belongs to another program that the person has just clicked.
func ours(window windows.HWND) bool {
	var process uint32
	_, _ = windows.GetWindowThreadProcessId(window, &process)
	return process == windows.GetCurrentProcessId() && windows.IsWindowVisible(window)
}

// Windows keeps every callback for good, so there is only one.
var firstOfOurs = sync.OnceValue(func() uintptr {
	return windows.NewCallback(func(window windows.HWND, found *windows.HWND) uintptr {
		if ours(window) {
			*found = window
			return 0 // enough
		}
		return 1
	})
})

func window() uintptr {
	if w := windows.GetForegroundWindow(); ours(w) {
		return uintptr(w)
	}
	var found windows.HWND
	_ = windows.EnumWindows(firstOfOurs(), unsafe.Pointer(&found)) // stopping it is an error, too
	if found == 0 {
		found = windows.GetForegroundWindow()
	}
	return uintptr(found)
}

// watch tells Windows to close its window when ctx ends.
func (k *Key) watch(ctx context.Context) (*windows.GUID, func(), error) {
	id := new(windows.GUID)
	if r, _, _ := k.cancellationID.Call(uintptr(unsafe.Pointer(id))); int32(r) < 0 {
		return nil, nil, result(r)
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			// The dialog may not be open yet, so repeat until the call is back.
			for {
				k.cancel.Call(uintptr(unsafe.Pointer(id)))
				select {
				case <-done:
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
		case <-done:
		}
	}()
	return id, func() { close(done) }, nil
}

func (k *Key) Register(ctx context.Context, v text.ApprovalRegisterKey, known [][]byte) ([]byte, error) {
	b, err := text.Bytes(v)
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(v.Username)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, securitykey.ErrCancelled
	}
	cancelID, done, err := k.watch(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	yes := int32(1)
	ext := []extension{
		{wide("credProtect"), uint32(unsafe.Sizeof(credProtect{})), unsafe.Pointer(&credProtect{3, 1})},
		// Windows may ignore this for a credential that isn't stored on the key
		// (a remark in libfido2). So nobody may rely on the confirmation.
		{wide("hmac-secret"), 4, unsafe.Pointer(&yes)},
	}
	rp := &rpInfo{1, wide(approval.Names[0]), wide(securitykey.ShownName), nil}
	var userID [32]byte // random: it says nothing about the person
	rand.Read(userID[:])
	user := &userInfo{1, uint32(len(userID)), &userID[0], name, nil, name}
	params := &coseParams{1, &coseParam{1, publicKey, fido.ES256}}
	cd := client(b)
	o := &makeOptions{
		Version: 5, Timeout: uint32(k.Timeout.Milliseconds()),
		Extensions: extensions{uint32(len(ext)), &ext[0]},
		Attachment: crossPlatform, UserVerification: uvRequired, Attestation: attestDirect,
		Cancellation: cancelID, Exclude: list(known),
		// RequireResident and PreferResident stay 0: nothing is stored on the key.
	}
	if k.API >= 6 {
		o.Version, o.EnablePRF = 6, 1
	}
	if k.API >= 8 {
		o.Version = 8
		o.HintCount, o.Hints = securityKeyHint()
	}
	var a *attestation
	hr, _, _ := k.makeCredential.Call(window(), uintptr(unsafe.Pointer(rp)), uintptr(unsafe.Pointer(user)),
		uintptr(unsafe.Pointer(params)), uintptr(unsafe.Pointer(cd)), uintptr(unsafe.Pointer(o)), uintptr(unsafe.Pointer(&a)))
	runtime.KeepAlive(rp)
	runtime.KeepAlive(user)
	runtime.KeepAlive(params)
	runtime.KeepAlive(cd)
	runtime.KeepAlive(o)
	if err := result(hr); err != nil {
		return nil, err
	}
	if a == nil {
		return nil, errors.New("Windows returned nothing")
	}
	defer k.freeAttestation.Call(uintptr(unsafe.Pointer(a)))
	if a.Version >= 4 && a.StoredOnIt != 0 {
		return nil, errors.New("Windows says it stored something on the key, although we asked it not to")
	}
	return copyOut(a.Object, a.ObjectLen)
}

func (k *Key) Sign(ctx context.Context, v text.Approval, keys []approval.Key, secretSalt *text.Hash) (out approval.Signature, secret []byte, err error) {
	b, err := text.Bytes(v)
	if err != nil {
		return out, nil, err
	}
	if len(keys) == 0 { // or Windows offers stored passkeys
		return out, nil, securitykey.ErrUnknown
	}
	var allow [][]byte
	for _, x := range keys {
		allow = append(allow, x.Credential)
	}
	if err := ctx.Err(); err != nil {
		return out, nil, securitykey.ErrCancelled
	}
	cancelID, done, err := k.watch(ctx)
	if err != nil {
		return out, nil, err
	}
	defer done()
	o := &assertOptions{
		Version: 6, Timeout: uint32(k.Timeout.Milliseconds()),
		Attachment: crossPlatform, UserVerification: uvRequired,
		Cancellation: cancelID, Allow: list(allow),
	}
	if secretSalt != nil {
		// Without this flag Windows sends SHA-256("WebAuthn PRF" | 0 | salt) to the
		// key, and the secret is not the one from the Mac.
		if !k.forgetRawSalt {
			o.Flags = rawSalt
		}
		o.Salts = &saltValues{Global: &salt{FirstLen: 32, First: &secretSalt[0]}}
	}
	if k.API >= 8 {
		o.Version = 8
		o.HintCount, o.Hints = securityKeyHint()
	}
	rpID, cd := wide(approval.Names[0]), client(b)
	var a *assertion
	hr, _, _ := k.getAssertion.Call(window(), uintptr(unsafe.Pointer(rpID)), uintptr(unsafe.Pointer(cd)),
		uintptr(unsafe.Pointer(o)), uintptr(unsafe.Pointer(&a)))
	runtime.KeepAlive(rpID)
	runtime.KeepAlive(cd)
	runtime.KeepAlive(o)
	if err := result(hr); err != nil {
		return out, nil, err
	}
	if a == nil {
		return out, nil, errors.New("Windows returned nothing")
	}
	defer k.freeAssertion.Call(uintptr(unsafe.Pointer(a)))
	credential, err := copyOut(a.Credential.ID, a.Credential.IDLen)
	if err != nil {
		return out, nil, err
	}
	i := slices.IndexFunc(keys, func(x approval.Key) bool { return bytes.Equal(x.Credential, credential) })
	if i < 0 {
		return out, nil, securitykey.ErrUnknown
	}
	if out.Key, err = keys[i].ID(); err != nil {
		return out, nil, err
	}
	if out.AuthData, err = copyOut(a.AuthData, a.AuthDataLen); err != nil {
		return out, nil, err
	}
	if out.Signature, err = copyOut(a.Signature, a.SignatureLen); err != nil {
		return out, nil, err
	}
	if secretSalt != nil {
		if a.Version < 3 || a.Secret == nil || a.Secret.FirstLen != 32 || a.Secret.First == nil {
			return out, nil, securitykey.ErrUnfit
		}
		theirs := unsafe.Slice(a.Secret.First, 32)
		secret = bytes.Clone(theirs)
		clear(theirs) // the DLL frees it, but doesn't promise to wipe it
	}
	return out, secret, nil
}

func copyOut(p *byte, n uint32) ([]byte, error) {
	if p == nil || n == 0 || n > maxResultBytes {
		return nil, errors.New("Windows returned a part that is empty or too long")
	}
	return bytes.Clone(unsafe.Slice(p, n)), nil
}

// Error is a result code of Windows.
type Error uint32

func (e Error) Error() string { return fmt.Sprintf("Windows reports error 0x%08X", uint32(e)) }

// NotAcceptedParameter reports whether Windows disliked what we passed, before it
// asked the person anything.
func (e Error) NotAcceptedParameter() bool {
	return e == 0x80090027 || e == 0x80070057 // NTE_INVALID_PARAMETER, E_INVALIDARG
}

func result(hr uintptr) error {
	switch e := Error(uint32(hr)); e {
	case 0:
		return nil
	case 0x8009000F: // NTE_EXISTS
		return securitykey.ErrRegistered
	case 0x80090036, 0x800704C7, 0x800705B4: // cancelled, cancelled, timeout
		return securitykey.ErrCancelled
	case 0x80090011, 0x80090035: // NTE_NOT_FOUND, NTE_DEVICE_NOT_FOUND
		return securitykey.ErrUnknown
	default:
		if int32(e) >= 0 {
			return nil // S_FALSE and the like are successes; a missing result is noticed
		}
		return e
	}
}
