package ctap

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"

	"proidentity/remote/approval"
	"proidentity/remote/fido"
	"proidentity/remote/securitykey"
	"proidentity/remote/securitykey/pinproto"
	"proidentity/remote/text"
)

// The only commands this program can send.
const (
	makeCredential = 0x01
	getAssertion   = 0x02
	getInfo        = 0x04
	clientPIN      = 0x06
	selection      = 0x0b

	pinRetries    = 1
	pinAgreement  = 2
	pinTokenOld   = 5
	pinTokenTouch = 6 // fingerprint
	pinTokenNew   = 9

	mayRegister = 0x01
	maySign     = 0x02
)

// Answers of the key that mean something to a person.
const (
	statusExcluded       = 0x19
	statusDenied         = 0x27
	statusCancelled      = 0x2d
	statusNoCredentials  = 0x2e
	statusActionTimeout  = 0x2f
	statusPINInvalid     = 0x31
	statusPINBlocked     = 0x32
	statusPINAuthInvalid = 0x33
	statusPINAuthBlocked = 0x34
	statusPINNotSet      = 0x35
	statusUVBlocked      = 0x3c
	statusUVInvalid      = 0x3f
)

// Status is an answer we have no better words for.
type Status byte

func (s Status) Error() string { return fmt.Sprintf("the key answered with error %#02x", byte(s)) }

func statusError(s byte) error {
	switch s {
	case statusExcluded:
		return securitykey.ErrRegistered
	case statusNoCredentials:
		return securitykey.ErrUnknown
	case statusPINInvalid:
		return securitykey.ErrWrongPIN
	case statusPINBlocked:
		return securitykey.ErrLocked
	case statusPINAuthBlocked:
		return securitykey.ErrReplug
	case statusPINNotSet:
		return securitykey.ErrNoPIN
	case statusDenied, statusCancelled, statusActionTimeout:
		return securitykey.ErrCancelled
	}
	return Status(s)
}

// Info is what the key says about itself. It is not proven, so it only decides how
// to talk to the key, never whether to accept it.
type Info struct {
	Versions   []string        `cbor:"1,keyasint"`
	Extensions []string        `cbor:"2,keyasint"`
	AAGUID     []byte          `cbor:"3,keyasint"`
	Options    map[string]bool `cbor:"4,keyasint"`
	MaxMessage int             `cbor:"5,keyasint"`
	Protocols  []int           `cbor:"6,keyasint"`
	MaxList    int             `cbor:"7,keyasint"`
	Firmware   uint64          `cbor:"14,keyasint"`
}

// keys read CBOR in this form.
var form = func() cbor.EncMode {
	m, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return m
}()

func encode(v any) ([]byte, error) { return form.Marshal(v) }

// Client is one plugged-in key.
type Client struct {
	Info Info
	// AskPIN asks the person. tries is how many the key still allows. The result is
	// wiped after use.
	AskPIN func(tries int) ([]byte, error)
	// Touch is called when the key starts to blink. finger is true if it wants a
	// known finger and not just a touch.
	Touch func(finger bool)

	p  Packets
	ch *channel
}

// MinTries is how many PIN tries must be left before we ask. The last ones belong
// to the person: a wrong eighth PIN locks the key for good.
const MinTries = 3

// Open starts talking to a key. It changes nothing and makes nothing blink.
func Open(p Packets) (*Client, error) {
	ch, err := openChannel(p)
	if err != nil {
		return nil, err
	}
	c := &Client{p: p, ch: ch}
	if err := c.command(context.Background(), getInfo, nil, nil, &c.Info); err != nil {
		return nil, fmt.Errorf("reading the key's properties: %w", err)
	}
	if c.Info.MaxMessage < 1024 {
		c.Info.MaxMessage = 1024 // the default of the specification
	}
	return c, nil
}

func (c *Client) Close() error { return c.p.Close() }

// Choose is for several keys at once: all blink, and the one that somebody touches is meant. The others are closed.
func Choose(ctx context.Context, all []*Client) (chosen *Client, err error) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	type answer struct {
		c   *Client
		err error
	}
	answers := make(chan answer, len(all))
	for _, c := range all {
		go func() { answers <- answer{c, c.touched(ctx)} }()
	}
	for range all {
		a := <-answers
		if a.err == nil && chosen == nil {
			chosen = a.c
			stop() // the others needn't blink any more
			continue
		}
		err = cmp.Or(a.err, err)
		a.c.Close()
	}
	if chosen != nil {
		return chosen, nil
	}
	return nil, err
}

// touched makes the key blink until somebody touches it. Nothing is signed or changed.
func (c *Client) touched(ctx context.Context) error {
	if slices.ContainsFunc(c.Info.Versions, func(v string) bool { return strings.HasPrefix(v, "FIDO_2_") && v != "FIDO_2_0" && v != "FIDO_2_1_PRE" }) {
		return c.command(ctx, selection, nil, nil, nil)
	}
	// Older keys do the same for a registration with an empty proof of the PIN. After the touch they refuse it.
	err := c.command(ctx, makeCredential, map[int]any{1: make([]byte, 32), 2: map[string]string{"id": approval.Names[0]}, 3: map[string]any{"id": []byte{0}, "name": "-"},
		4: []map[string]any{{"type": "public-key", "alg": fido.ES256}}, 8: []byte{}, 9: 1}, nil, nil)
	if errors.Is(err, securitykey.ErrWrongPIN) || errors.Is(err, securitykey.ErrNoPIN) || errors.Is(err, Status(statusPINAuthInvalid)) {
		return nil
	}
	return cmp.Or(err, errChannel)
}

// command sends one command and decodes the answer into out.
func (c *Client) command(ctx context.Context, cmd byte, body any, touch func(), out any) error {
	msg := []byte{cmd}
	if body != nil {
		b, err := encode(body)
		if err != nil {
			return err
		}
		msg = append(msg, b...)
	}
	r, err := c.ch.call(ctx, msg, touch)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return securitykey.ErrCancelled
		}
		return err
	}
	if r[0] != 0 {
		return statusError(r[0])
	}
	if out == nil {
		return nil
	}
	return fido.Unmarshal(r[1:], out)
}

func (c *Client) can(ext string) bool { return slices.Contains(c.Info.Extensions, ext) }

func (c *Client) blink(finger bool) func() {
	return func() {
		if c.Touch != nil {
			c.Touch(finger)
		}
	}
}

// unlocked holds the secrets of one operation.
type unlocked struct {
	session *pinproto.Session
	ours    *ecdh.PublicKey
	token   []byte
}

func (u *unlocked) wipe() {
	u.session.Wipe()
	clear(u.token)
}

func (u *unlocked) sign(hash []byte) []byte {
	return pinproto.Authenticate(u.session.Version, u.token, hash)
}

type pinRequest struct {
	Protocol int         `cbor:"1,keyasint,omitempty"`
	Sub      int         `cbor:"2,keyasint"`
	Key      map[int]any `cbor:"3,keyasint,omitempty"`
	PINHash  []byte      `cbor:"6,keyasint,omitempty"`
	Rights   byte        `cbor:"9,keyasint,omitempty"`
	RPID     string      `cbor:"10,keyasint,omitempty"`
}

type pinAnswer struct {
	Key     cbor.RawMessage `cbor:"1,keyasint"`
	Token   []byte          `cbor:"2,keyasint"`
	Retries *int            `cbor:"3,keyasint"`
}

// unlock has the PIN or a finger checked. The key gives back a token that is good
// for one touch, and on newer keys only for our domain.
func (c *Client) unlock(ctx context.Context, rights byte, rpID string) (*unlocked, error) {
	version := 1
	if slices.Contains(c.Info.Protocols, 2) {
		version = 2
	}
	newTokens := c.Info.Options["pinUvAuthToken"]
	finger := c.Info.Options["uv"] && newTokens
	if !finger && !c.Info.Options["clientPin"] {
		return nil, securitykey.ErrNoPIN
	}
	u, err := c.agree(ctx, version)
	if err != nil {
		return nil, err
	}
	if finger {
		for range 3 {
			r := pinRequest{Protocol: version, Sub: pinTokenTouch, Key: pinproto.COSE(u.ours), Rights: rights, RPID: rpID}
			err = c.token(ctx, r, c.blink(true), u)
			if !errors.Is(err, Status(statusUVInvalid)) {
				break
			}
		}
		if err == nil {
			return u, nil
		}
		if !errors.Is(err, Status(statusUVBlocked)) && !errors.Is(err, Status(statusUVInvalid)) || !c.Info.Options["clientPin"] {
			u.wipe()
			return nil, err
		}
		// The finger wasn't recognised. Now only the PIN helps.
	}

	var left pinAnswer
	if err := c.command(ctx, clientPIN, pinRequest{Protocol: version, Sub: pinRetries}, nil, &left); err != nil {
		u.wipe()
		return nil, err
	}
	switch {
	case left.Retries == nil:
		u.wipe()
		return nil, errChannel
	case *left.Retries == 0:
		u.wipe()
		return nil, securitykey.ErrLocked
	case *left.Retries < MinTries:
		u.wipe()
		return nil, securitykey.ErrFewTries
	}
	if c.AskPIN == nil {
		u.wipe()
		return nil, errors.New("nobody can be asked for the PIN")
	}
	pin, err := c.AskPIN(*left.Retries)
	if err != nil {
		u.wipe()
		return nil, err
	}
	defer clear(pin)
	// Too short or too long can't be right. Don't waste one of the tries.
	if utf8.RuneCount(pin) < 4 || len(pin) > 63 || !utf8.Valid(pin) || bytes.IndexByte(pin, 0) >= 0 {
		u.wipe()
		return nil, fmt.Errorf("%w: a PIN has 4 to 63 characters, nothing was sent to the key", securitykey.ErrWrongPIN)
	}
	h := sha256.Sum256(pin)
	defer clear(h[:])
	enc, err := u.session.Encrypt(h[:16])
	if err != nil {
		u.wipe()
		return nil, err
	}
	r := pinRequest{Protocol: version, Sub: pinTokenOld, Key: pinproto.COSE(u.ours), PINHash: enc}
	if newTokens {
		r.Sub, r.Rights, r.RPID = pinTokenNew, rights, rpID
	}
	// There is no second try here: the person decides about every one.
	if err := c.token(ctx, r, nil, u); err != nil {
		u.wipe()
		return nil, err
	}
	return u, nil
}

func (c *Client) agree(ctx context.Context, version int) (*unlocked, error) {
	var a pinAnswer
	if err := c.command(ctx, clientPIN, pinRequest{Protocol: version, Sub: pinAgreement}, nil, &a); err != nil {
		return nil, err
	}
	peer, err := pinproto.ParseCOSE(a.Key)
	if err != nil {
		return nil, err
	}
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	s, err := pinproto.New(version, priv, peer)
	if err != nil {
		return nil, err
	}
	return &unlocked{session: s, ours: priv.PublicKey()}, nil
}

func (c *Client) token(ctx context.Context, r pinRequest, touch func(), u *unlocked) error {
	var a pinAnswer
	if err := c.command(ctx, clientPIN, r, touch, &a); err != nil {
		return err
	}
	t, err := u.session.Decrypt(a.Token)
	if err != nil {
		return err
	}
	if len(t) != 32 && (len(t) != 16 || u.session.Version != 1) {
		return errChannel
	}
	u.token = t
	return nil
}

type descriptor struct {
	ID   []byte `cbor:"id"`
	Type string `cbor:"type"`
}

func descriptors(ids [][]byte) []descriptor {
	var out []descriptor
	for _, id := range ids {
		out = append(out, descriptor{id, "public-key"})
	}
	return out
}

type assertRequest struct {
	RPID       string          `cbor:"1,keyasint"`
	Hash       []byte          `cbor:"2,keyasint"`
	Allow      []descriptor    `cbor:"3,keyasint,omitempty"`
	Extensions map[string]any  `cbor:"4,keyasint,omitempty"`
	Options    map[string]bool `cbor:"5,keyasint,omitempty"`
	Param      []byte          `cbor:"6,keyasint,omitempty"`
	Protocol   int             `cbor:"7,keyasint,omitempty"`
}

type assertAnswer struct {
	Credential *descriptor `cbor:"1,keyasint"`
	AuthData   []byte      `cbor:"2,keyasint"`
	Signature  []byte      `cbor:"3,keyasint"`
}

// find asks silently which of many credentials this key knows. A key takes only a
// few of them at a time. The hash is all zeros, so what the key signs here is worth
// nothing, and it lacks the mark for a touch.
func (c *Client) find(ctx context.Context, u *unlocked, rpID string, ids [][]byte) ([]byte, error) {
	perCall := max(1, c.Info.MaxList)
	zero := make([]byte, 32)
	for len(ids) > 0 {
		n, size := 0, 0
		for n < len(ids) && n < perCall {
			size += len(ids[n]) + 24
			if n > 0 && size > c.Info.MaxMessage-300 {
				break
			}
			n++
		}
		var a assertAnswer
		err := c.command(ctx, getAssertion, assertRequest{RPID: rpID, Hash: zero, Allow: descriptors(ids[:n]),
			Options: map[string]bool{"up": false}, Param: u.sign(zero), Protocol: u.session.Version}, nil, &a)
		switch {
		case err == nil && a.Credential != nil && known(ids[:n], a.Credential.ID):
			return a.Credential.ID, nil
		case err == nil && n == 1:
			return ids[0], nil
		case err == nil:
			return nil, errChannel
		case !errors.Is(err, securitykey.ErrUnknown):
			return nil, err
		}
		ids = ids[n:]
	}
	return nil, nil
}

func known(ids [][]byte, id []byte) bool {
	return slices.ContainsFunc(ids, func(x []byte) bool { return bytes.Equal(x, id) })
}

// Register is for securitykey.Token.
func (c *Client) Register(ctx context.Context, v text.ApprovalRegisterKey, known [][]byte) ([]byte, error) {
	b, err := text.Bytes(v)
	if err != nil {
		return nil, err
	}
	var userID [32]byte // random: it says nothing about the person
	rand.Read(userID[:])
	return c.Make(ctx, approval.Names[0], userID[:], v.Username, b, known)
}

// Sign is for securitykey.Token.
func (c *Client) Sign(ctx context.Context, v text.Approval, keys []approval.Key, salt *text.Hash) (s approval.Signature, secret []byte, err error) {
	b, err := text.Bytes(v)
	if err != nil {
		return s, nil, err
	}
	var ids [][]byte
	for _, k := range keys {
		ids = append(ids, k.Credential)
	}
	var raw []byte
	if salt != nil {
		raw = salt[:]
	}
	a, err := c.Get(ctx, approval.Names[0], b, ids, raw)
	if err != nil {
		return s, nil, err
	}
	for _, k := range keys {
		if bytes.Equal(k.Credential, a.Credential) {
			s.Key, err = k.ID()
		}
	}
	s.AuthData, s.Signature = a.AuthData, a.Signature
	return s, a.Secret, err
}

// Answer is what the key gives for Get. Secret is only for the caller's memory.
type Answer struct{ Credential, AuthData, Signature, Secret []byte }

// Make registers a credential under a name. It isn't stored on the key.
func (c *Client) Make(ctx context.Context, name string, userID []byte, username string, message []byte, exclude [][]byte) ([]byte, error) {
	if !c.can("hmac-secret") || !c.can("credProtect") {
		return nil, securitykey.ErrUnfit
	}
	u, err := c.unlock(ctx, mayRegister|maySign, name)
	if err != nil {
		return nil, err
	}
	defer u.wipe()
	var registered []descriptor
	if len(exclude) > 0 {
		id, err := c.find(ctx, u, name, exclude)
		if err != nil {
			return nil, err
		}
		if id != nil {
			// The key refuses by itself, after a touch. So nobody can find out without
			// the person which accounts a key belongs to.
			registered = descriptors([][]byte{id})
		}
	}
	hash := sha256.Sum256(message)
	req := struct {
		Hash       []byte            `cbor:"1,keyasint"`
		RP         map[string]string `cbor:"2,keyasint"`
		User       map[string]any    `cbor:"3,keyasint"`
		Params     []map[string]any  `cbor:"4,keyasint"`
		Exclude    []descriptor      `cbor:"5,keyasint,omitempty"`
		Extensions map[string]any    `cbor:"6,keyasint"`
		Param      []byte            `cbor:"8,keyasint"`
		Protocol   int               `cbor:"9,keyasint"`
	}{
		Hash:    hash[:],
		RP:      map[string]string{"id": name, "name": securitykey.ShownName},
		User:    map[string]any{"id": userID, "name": username, "displayName": username},
		Params:  []map[string]any{{"type": "public-key", "alg": fido.ES256}},
		Exclude: registered,
		// Level 3: the key itself refuses to use this credential without PIN or
		// fingerprint. The option "rk" (stored on the key) is never sent.
		Extensions: map[string]any{"credProtect": 3, "hmac-secret": true},
		Param:      u.sign(hash[:]),
		Protocol:   u.session.Version,
	}
	var a struct {
		Format   string          `cbor:"1,keyasint"`
		AuthData []byte          `cbor:"2,keyasint"`
		AttStmt  cbor.RawMessage `cbor:"3,keyasint"`
	}
	if err := c.command(ctx, makeCredential, req, c.blink(false), &a); err != nil {
		return nil, err
	}
	if a.AttStmt == nil {
		a.AttStmt = cbor.RawMessage{0xa0} // newer keys leave an empty proof out
	}
	// The form in which Windows gives a registration, so whoever checks sees only one.
	return encode(map[string]any{"fmt": a.Format, "authData": a.AuthData, "attStmt": a.AttStmt})
}

// Get has a message signed, and if a salt is given, the recording secret calculated with the
// same touch.
func (c *Client) Get(ctx context.Context, name string, message []byte, allow [][]byte, salt []byte) (*Answer, error) {
	if len(allow) == 0 { // or the key would search its own
		return nil, securitykey.ErrUnknown
	}
	if salt != nil && len(salt) != 32 {
		return nil, errors.New("the salt must have 32 bytes")
	}
	if salt != nil && !c.can("hmac-secret") {
		return nil, securitykey.ErrUnfit
	}
	u, err := c.unlock(ctx, maySign, name)
	if err != nil {
		return nil, err
	}
	defer u.wipe()
	if len(allow) > 1 {
		id, err := c.find(ctx, u, name, allow)
		if err != nil {
			return nil, err
		}
		if id == nil {
			return nil, securitykey.ErrUnknown
		}
		allow = [][]byte{id}
	}
	hash := sha256.Sum256(message)
	req := assertRequest{RPID: name, Hash: hash[:], Allow: descriptors(allow),
		Param: u.sign(hash[:]), Protocol: u.session.Version}
	if salt != nil {
		// The salt goes to the key as it is. On Windows a flag is needed for the same.
		enc, err := u.session.Encrypt(salt)
		if err != nil {
			return nil, err
		}
		in := map[int]any{1: pinproto.COSE(u.ours), 2: enc, 3: u.session.Authenticate(enc)}
		if u.session.Version != 1 {
			in[4] = u.session.Version
		}
		req.Extensions = map[string]any{"hmac-secret": in}
	}
	var a assertAnswer
	if err := c.command(ctx, getAssertion, req, c.blink(false), &a); err != nil {
		return nil, err
	}
	out := &Answer{Credential: allow[0], AuthData: a.AuthData, Signature: a.Signature}
	if a.Credential != nil && !bytes.Equal(a.Credential.ID, allow[0]) {
		return nil, errChannel
	}
	if salt != nil {
		ad, err := fido.ParseAuthData(a.AuthData)
		if err != nil {
			return nil, err
		}
		// Without this mark the key used its other secret, the one without PIN.
		if !ad.Has(fido.Verified) {
			return nil, securitykey.ErrUnfit
		}
		var enc fido.Bytes
		raw, ok := ad.Extensions["hmac-secret"]
		if !ok || fido.Unmarshal(raw, &enc) != nil {
			return nil, securitykey.ErrUnfit
		}
		if out.Secret, err = u.session.Decrypt(enc); err != nil || len(out.Secret) != 32 {
			return nil, securitykey.ErrUnfit
		}
	}
	return out, nil
}
