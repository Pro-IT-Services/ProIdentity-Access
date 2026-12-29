package softkey

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"slices"
	"sync"

	"github.com/fxamacker/cbor/v2"

	"proidentity/remote/fido"
	"proidentity/remote/securitykey/pinproto"
)

// CTAP2 commands and status codes.
const (
	CmdMakeCredential = 0x01
	CmdGetAssertion   = 0x02
	CmdGetInfo        = 0x04
	CmdClientPIN      = 0x06
	CmdReset          = 0x07
	CmdSelection      = 0x0b

	ok                   = 0x00
	errInvalidCommand    = 0x01
	errInvalidParameter  = 0x02
	errInvalidCBOR       = 0x12
	errMissingParameter  = 0x14
	errExcluded          = 0x19
	errUnsupportedAlg    = 0x26
	errOperationDenied   = 0x27
	errUnsupportedOption = 0x2b
	errCancelled         = 0x2d
	errNoCredentials     = 0x2e
	errActionTimeout     = 0x2f
	errPINInvalid        = 0x31
	errPINBlocked        = 0x32
	errPINAuthInvalid    = 0x33
	errPINAuthBlocked    = 0x34
	errPINNotSet         = 0x35
	errTokenRequired     = 0x36
	errTooLarge          = 0x39
	errUVInvalid         = 0x3f
)

// Config describes which key is imitated.
type Config struct {
	Model  [16]byte
	PIN    string      // empty: the key has no PIN yet
	CTAP20 bool        // like firmware 5.2: only PIN protocol 1, token without rights
	NoHMAC bool        // the key can't do hmac-secret
	Finger func() bool // fingerprint reader: true for a known finger
	NoLate bool        // hmac-secret works only if it was asked for when registering
	Attest func(message []byte) (format string, attStmt any)
	// Quiet leaves out the confirmation of hmac-secret, as if Windows had not passed
	// the question on.
	Quiet bool
	// Touch is called when the key blinks. It returns a status: 0 for "touched".
	Touch func(ctx context.Context) byte
}

// Touch results for tests.
const (
	Touched   = ok
	Denied    = errOperationDenied
	TimedOut  = errActionTimeout
	Cancelled = errCancelled
)

// USB is a software key down to its USB packets (HID): with a PIN and its counter, touch,
// registrations that aren't stored on the key, and two different secrets with and without PIN.
// Only the tests of ctap and winkey need it.
type USB struct {
	mu         sync.Mutex
	cfg        Config
	master     [32]byte
	pinHash    []byte
	retries    int
	bootFails  int
	counter    uint32
	agreement  *ecdh.PrivateKey
	token      []byte
	tokenPerms byte
	tokenRPID  string

	// Stored counts credentials stored on the key. It must stay 0.
	Stored int
	// Commands records every command and PIN subcommand, so that tests can prove
	// what a program did not do.
	Commands []string
	Touches  int
}

func NewUSB(cfg Config) *USB {
	k := &USB{cfg: cfg, retries: 8}
	rand.Read(k.master[:])
	if cfg.PIN != "" {
		h := sha256.Sum256([]byte(cfg.PIN))
		k.pinHash = h[:16]
	}
	k.PowerCycle()
	return k
}

// PowerCycle is unplugging the key and plugging it in again.
func (k *USB) PowerCycle() {
	k.bootFails = 0
	k.newAgreement()
	k.newToken()
}

func (k *USB) newAgreement() {
	p, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	k.agreement = p
}

func (k *USB) newToken() {
	k.token = make([]byte, 32)
	rand.Read(k.token)
	k.tokenPerms, k.tokenRPID = 0, ""
}

// Handle runs one CTAP2 command: first byte command, then CBOR. The answer starts
// with the status.
func (k *USB) Handle(ctx context.Context, msg []byte) []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(msg) == 0 {
		return []byte{errInvalidCommand}
	}
	if len(msg) > k.maxMsg() {
		return []byte{errTooLarge}
	}
	cmd, body := msg[0], msg[1:]
	switch cmd {
	case CmdGetInfo:
		k.log("getInfo")
		return answer(k.info())
	case CmdMakeCredential:
		k.log("makeCredential")
		return answer(k.makeCredential(ctx, body))
	case CmdGetAssertion:
		k.log("getAssertion")
		return answer(k.getAssertion(ctx, body))
	case CmdClientPIN:
		return answer(k.clientPIN(body))
	case CmdSelection:
		if k.cfg.CTAP20 { // it came with CTAP 2.1
			return []byte{errInvalidCommand}
		}
		k.log("selection")
		return []byte{k.touch(ctx)}
	}
	k.log("FORBIDDEN")
	return []byte{errInvalidCommand}
}

func (k *USB) log(s string) { k.Commands = append(k.Commands, s) }

func (k *USB) maxMsg() int { return 1200 }

func answer(v any, status byte) []byte {
	if status != ok {
		return []byte{status}
	}
	if v == nil {
		return []byte{ok}
	}
	return append([]byte{ok}, Encode(v)...)
}

func (k *USB) info() (any, byte) {
	ext := []string{"credProtect"}
	if !k.cfg.NoHMAC {
		ext = append(ext, "hmac-secret")
	}
	m := map[int]any{
		1: []string{"U2F_V2", "FIDO_2_0", "FIDO_2_1"},
		2: ext,
		3: k.cfg.Model[:],
		4: map[string]bool{"rk": true, "up": true, "plat": false, "clientPin": k.pinHash != nil,
			"pinUvAuthToken": true, "makeCredUvNotRqd": true},
		5:  k.maxMsg(),
		6:  []int{2, 1},
		7:  8,
		8:  128,
		9:  []string{"usb"},
		10: []any{map[string]any{"type": "public-key", "alg": fido.ES256}},
	}
	if k.cfg.Finger != nil {
		m[4].(map[string]bool)["uv"] = true
	}
	if k.cfg.CTAP20 {
		m[1] = []string{"U2F_V2", "FIDO_2_0"}
		m[4] = map[string]bool{"rk": true, "up": true, "plat": false, "clientPin": k.pinHash != nil}
		m[6] = []int{1}
		delete(m, 9)
		delete(m, 10)
	}
	return m, ok
}

func (k *USB) touch(ctx context.Context) byte {
	k.Touches++
	if k.cfg.Touch == nil {
		return ok
	}
	return k.cfg.Touch(ctx)
}

type credential struct {
	ID   []byte `cbor:"id"`
	Type string `cbor:"type"`
}

type makeRequest struct {
	Hash []byte `cbor:"1,keyasint"`
	RP   struct {
		ID   string `cbor:"id"`
		Name string `cbor:"name"`
	} `cbor:"2,keyasint"`
	User struct {
		ID          []byte `cbor:"id"`
		Name        string `cbor:"name"`
		DisplayName string `cbor:"displayName"`
	} `cbor:"3,keyasint"`
	Params []struct {
		Type string `cbor:"type"`
		Alg  int    `cbor:"alg"`
	} `cbor:"4,keyasint"`
	Exclude    []credential               `cbor:"5,keyasint"`
	Extensions map[string]cbor.RawMessage `cbor:"6,keyasint"`
	Options    map[string]bool            `cbor:"7,keyasint"`
	Param      []byte                     `cbor:"8,keyasint"`
	Protocol   int                        `cbor:"9,keyasint"`
}

func (k *USB) makeCredential(ctx context.Context, body []byte) (any, byte) {
	var r makeRequest
	if err := fido.Unmarshal(body, &r); err != nil {
		return nil, errInvalidCBOR
	}
	if len(r.Hash) != 32 || r.RP.ID == "" || len(r.User.ID) == 0 || len(r.Params) == 0 {
		return nil, errMissingParameter
	}
	if len(r.Exclude) > 8 {
		return nil, errTooLarge
	}
	es256 := false
	for _, p := range r.Params {
		es256 = es256 || (p.Type == "public-key" && p.Alg == fido.ES256)
	}
	if !es256 {
		return nil, errUnsupportedAlg
	}
	if up, set := r.Options["up"]; set && !up {
		return nil, errUnsupportedOption
	}
	if r.Param != nil && len(r.Param) == 0 { // somebody only wants to know which key is touched
		if s := k.touch(ctx); s != ok {
			return nil, s
		}
		if k.pinHash == nil {
			return nil, errPINNotSet
		}
		return nil, errPINInvalid
	}
	uv, status := k.verified(r.Param, r.Protocol, r.Hash, r.RP.ID, 0x01)
	if status != ok {
		return nil, status
	}
	flags := byte(fido.Touched | fido.Registered)
	if uv {
		flags |= fido.Verified
	}
	protect := byte(1)
	outputs := map[string]any{}
	if raw, present := r.Extensions["credProtect"]; present {
		var v int
		if fido.Unmarshal(raw, &v) != nil || v < 1 || v > 3 {
			return nil, errInvalidParameter
		}
		protect = byte(v)
		outputs["credProtect"] = v
	}
	secret := byte(0)
	if raw, present := r.Extensions["hmac-secret"]; present && !k.cfg.NoHMAC && !k.cfg.Quiet {
		var v bool
		if fido.Unmarshal(raw, &v) != nil {
			return nil, errInvalidParameter
		}
		if v {
			secret = 1
		}
		outputs["hmac-secret"] = v
	}
	rpHash := sha256.Sum256([]byte(r.RP.ID))
	for _, c := range r.Exclude {
		if o := k.open(rpHash, c.ID); o != nil && (o.protect < 3 || uv) {
			if s := k.touch(ctx); s != ok {
				return nil, s
			}
			return nil, errExcluded
		}
	}
	if s := k.touch(ctx); s != ok {
		return nil, s
	}
	if r.Options["rk"] {
		k.Stored++
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	id := k.seal(rpHash, priv, protect, secret)
	point := must(priv.PublicKey.Bytes())
	cose := Encode(map[int]any{1: 2, 3: fido.ES256, -1: 1, -2: point[1:33], -3: point[33:]})
	data := append([]byte{}, k.cfg.Model[:]...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(id)))
	data = append(append(data, id...), cose...)
	ad := k.authData(rpHash, flags, data, outputs)
	k.useToken()
	format, stmt := "none", any(map[string]any{})
	if k.cfg.Attest != nil {
		format, stmt = k.cfg.Attest(append(bytes.Clone(ad), r.Hash...))
	}
	return map[int]any{1: format, 2: ad, 3: stmt}, ok
}

type hmacInput struct {
	Key      cbor.RawMessage `cbor:"1,keyasint"`
	SaltEnc  []byte          `cbor:"2,keyasint"`
	SaltAuth []byte          `cbor:"3,keyasint"`
	Protocol int             `cbor:"4,keyasint"`
}

type assertRequest struct {
	RPID       string                     `cbor:"1,keyasint"`
	Hash       []byte                     `cbor:"2,keyasint"`
	Allow      []credential               `cbor:"3,keyasint"`
	Extensions map[string]cbor.RawMessage `cbor:"4,keyasint"`
	Options    map[string]bool            `cbor:"5,keyasint"`
	Param      []byte                     `cbor:"6,keyasint"`
	Protocol   int                        `cbor:"7,keyasint"`
}

func (k *USB) getAssertion(ctx context.Context, body []byte) (any, byte) {
	var r assertRequest
	if err := fido.Unmarshal(body, &r); err != nil {
		return nil, errInvalidCBOR
	}
	if r.RPID == "" || len(r.Hash) != 32 {
		return nil, errMissingParameter
	}
	if len(r.Allow) > 8 {
		return nil, errTooLarge
	}
	up := true
	if v, set := r.Options["up"]; set {
		up = v
	}
	uv, status := k.verified(r.Param, r.Protocol, r.Hash, r.RPID, 0x02)
	if status != ok {
		return nil, status
	}
	rpHash := sha256.Sum256([]byte(r.RPID))
	var cred *opened
	for _, c := range r.Allow {
		if o := k.open(rpHash, c.ID); o != nil && (o.protect < 3 || uv) {
			cred = o
			break
		}
	}
	if cred == nil {
		return nil, errNoCredentials
	}
	raw, wantSecret := r.Extensions["hmac-secret"]
	if wantSecret && !up {
		return nil, errUnsupportedOption
	}
	flags := byte(0)
	if up {
		if s := k.touch(ctx); s != ok {
			return nil, s
		}
		flags |= fido.Touched
	}
	if uv {
		flags |= fido.Verified
	}
	if up {
		k.useToken()
	}
	outputs := map[string]any{}
	if wantSecret && !k.cfg.NoHMAC && (cred.secret == 1 || !k.cfg.NoLate) {
		out, status := k.hmacSecret(raw, cred.id, uv)
		if status != ok {
			return nil, status
		}
		outputs["hmac-secret"] = out
	}
	ad := k.authData(rpHash, flags, nil, outputs)
	digest := sha256.Sum256(append(bytes.Clone(ad), r.Hash...))
	sig, err := ecdsa.SignASN1(rand.Reader, cred.priv, digest[:])
	if err != nil {
		panic(err)
	}
	return map[int]any{1: map[string]any{"id": cred.id, "type": "public-key"}, 2: ad, 3: sig}, ok
}

func (k *USB) hmacSecret(raw, id []byte, uv bool) ([]byte, byte) {
	var in hmacInput
	if fido.Unmarshal(raw, &in) != nil {
		return nil, errInvalidCBOR
	}
	if in.Protocol == 0 {
		in.Protocol = 1
	}
	if k.cfg.CTAP20 && in.Protocol != 1 {
		return nil, errInvalidParameter
	}
	peer, err := pinproto.ParseCOSE(in.Key)
	if err != nil {
		return nil, errInvalidParameter
	}
	s, err := pinproto.New(in.Protocol, k.agreement, peer)
	if err != nil {
		return nil, errInvalidParameter
	}
	if !s.Verify(in.SaltEnc, in.SaltAuth) {
		return nil, errPINAuthInvalid
	}
	salts, err := s.Decrypt(in.SaltEnc)
	if err != nil || (len(salts) != 32 && len(salts) != 64) {
		return nil, errInvalidParameter
	}
	// Two unrelated secrets per credential. Which one is used depends on whether a
	// PIN was checked, so both systems must always ask for it.
	name := "without PIN"
	if uv {
		name = "with PIN"
	}
	credRandom := k.derive(name, id)
	var out []byte
	for len(salts) > 0 {
		out = append(out, mac(credRandom, salts[:32])...)
		salts = salts[32:]
	}
	enc, err := s.Encrypt(out)
	if err != nil {
		panic(err)
	}
	return enc, ok
}

// verified checks the PIN token of a request. right is 1 for registering and 2 for
// signing.
func (k *USB) verified(param []byte, protocol int, hash []byte, rpID string, right byte) (bool, byte) {
	if param == nil {
		return false, ok
	}
	if protocol != 1 && (protocol != 2 || k.cfg.CTAP20) {
		return false, errInvalidParameter
	}
	if k.pinHash == nil {
		return false, errPINNotSet
	}
	if subtle.ConstantTimeCompare(pinproto.Authenticate(protocol, k.token, hash), param) != 1 {
		return false, errPINAuthInvalid
	}
	if k.cfg.CTAP20 {
		if k.tokenPerms == 0 {
			return false, errPINAuthInvalid
		}
		return true, ok
	}
	if k.tokenPerms&right == 0 || (k.tokenRPID != "" && k.tokenRPID != rpID) {
		return false, errPINAuthInvalid
	}
	return true, ok
}

// useToken takes the rights away after one touch, as CTAP 2.1 requires. So one PIN
// entry never gives two signatures.
func (k *USB) useToken() {
	if !k.cfg.CTAP20 {
		k.tokenPerms = 0
	}
}

type pinRequest struct {
	Protocol   int             `cbor:"1,keyasint"`
	Sub        int             `cbor:"2,keyasint"`
	Key        cbor.RawMessage `cbor:"3,keyasint"`
	Param      []byte          `cbor:"4,keyasint"`
	NewPIN     []byte          `cbor:"5,keyasint"`
	PINHashEnc []byte          `cbor:"6,keyasint"`
	Perms      byte            `cbor:"9,keyasint"`
	RPID       string          `cbor:"10,keyasint"`
}

func (k *USB) clientPIN(body []byte) (any, byte) {
	var r pinRequest
	if err := fido.Unmarshal(body, &r); err != nil {
		return nil, errInvalidCBOR
	}
	if r.Sub != 1 && r.Protocol != 1 && (r.Protocol != 2 || k.cfg.CTAP20) {
		return nil, errInvalidParameter
	}
	switch r.Sub {
	case 1:
		k.log("PIN retries")
		return map[int]any{3: k.retries}, ok
	case 2:
		k.log("key agreement")
		return map[int]any{1: pinproto.COSE(k.agreement.PublicKey())}, ok
	case 5, 9:
		k.log("PIN token")
		if r.Sub == 9 && (k.cfg.CTAP20 || r.Perms == 0) {
			return nil, errInvalidParameter
		}
		return k.pinToken(r)
	}
	if r.Sub == 6 && k.cfg.Finger != nil && r.Perms != 0 {
		k.log("fingerprint token")
		k.Touches++
		if !k.cfg.Finger() {
			return nil, errUVInvalid
		}
		peer, err := pinproto.ParseCOSE(r.Key)
		if err != nil {
			return nil, errInvalidParameter
		}
		s, err := pinproto.New(r.Protocol, k.agreement, peer)
		if err != nil {
			return nil, errInvalidParameter
		}
		return k.giveToken(s, r.Perms, r.RPID)
	}
	// Setting or changing the PIN would change the owner's key.
	k.log("FORBIDDEN")
	return nil, errInvalidParameter
}

func (k *USB) pinToken(r pinRequest) (any, byte) {
	if k.pinHash == nil {
		return nil, errPINNotSet
	}
	if k.retries == 0 {
		return nil, errPINBlocked
	}
	if k.bootFails >= 3 {
		return nil, errPINAuthBlocked
	}
	peer, err := pinproto.ParseCOSE(r.Key)
	if err != nil {
		return nil, errInvalidParameter
	}
	s, err := pinproto.New(r.Protocol, k.agreement, peer)
	if err != nil {
		return nil, errInvalidParameter
	}
	k.retries-- // counted before the check, so pulling the key out gains nothing
	hash, err := s.Decrypt(r.PINHashEnc)
	if err != nil || subtle.ConstantTimeCompare(hash, k.pinHash) != 1 {
		k.newAgreement()
		k.bootFails++
		switch {
		case k.retries == 0:
			return nil, errPINBlocked
		case k.bootFails >= 3:
			return nil, errPINAuthBlocked
		}
		return nil, errPINInvalid
	}
	k.retries, k.bootFails = 8, 0
	if r.Sub == 5 {
		r.Perms = 0x03
	}
	return k.giveToken(s, r.Perms, r.RPID)
}

func (k *USB) giveToken(s *pinproto.Session, perms byte, rpID string) (any, byte) {
	k.newToken()
	k.tokenPerms, k.tokenRPID = perms, rpID
	enc, err := s.Encrypt(k.token)
	if err != nil {
		panic(err)
	}
	return map[int]any{2: enc}, ok
}

func (k *USB) authData(rpHash [32]byte, flags byte, attested []byte, outputs map[string]any) []byte {
	k.counter++
	if len(outputs) > 0 {
		flags |= fido.Extended
	}
	ad := append([]byte{}, rpHash[:]...)
	ad = append(ad, flags)
	ad = binary.BigEndian.AppendUint32(ad, k.counter)
	ad = append(ad, attested...)
	if len(outputs) > 0 {
		ad = append(ad, Encode(outputs)...)
	}
	return ad
}

type opened struct {
	id      []byte
	priv    *ecdsa.PrivateKey
	protect byte
	secret  byte
}

// seal puts the private key, locked with the key's own secret, into the
// credential ID. That is how a real key signs for credentials it doesn't store.
func (k *USB) seal(rpHash [32]byte, priv *ecdsa.PrivateKey, protect, secret byte) []byte {
	d, err := priv.Bytes()
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, 12)
	rand.Read(nonce)
	return k.aead().Seal(nonce, nonce, append(d, protect, secret), rpHash[:])
}

func (k *USB) open(rpHash [32]byte, id []byte) *opened {
	if len(id) < 12 {
		return nil
	}
	plain, err := k.aead().Open(nil, id[:12], id[12:], rpHash[:])
	if err != nil || len(plain) != 34 {
		return nil
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), plain[:32])
	if err != nil {
		return nil
	}
	return &opened{slices.Clone(id), priv, plain[32], plain[33]}
}

func (k *USB) aead() cipher.AEAD {
	block, err := aes.NewCipher(k.derive("credentials", nil))
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return g
}

func (k *USB) derive(name string, data []byte) []byte {
	return mac(k.master[:], append([]byte(name+"\x00"), data...))
}

func mac(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}
