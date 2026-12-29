package remote

import (
	"bytes"
	"context"
	"crypto/hpke"
	"errors"
	"slices"
	"sync"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/appside"
	"proidentity/remote/attest"
	"proidentity/remote/papers"
	"proidentity/remote/securitykey"
	"proidentity/remote/text"
)

// What a security key can answer, in words that the page explains.
const (
	codeKeyCancelled = "key-cancelled"
	codeKeyTwice     = "key-registered"
	codeKeyUnknown   = "key-unknown" // it isn't one of this person's
	codeKeyPIN       = "key-pin"
	codeKeyLocked    = "key-locked"
	codeKeyReplug    = "key-replug"
	codeKeyNoPIN     = "key-no-pin"
	codeKeyFewTries  = "key-few-tries"
	codeKeyUnfit     = "key-unfit"
	codeKeyNone      = "key-none" // plugged in
	codeKeyFirmware  = "key-firmware"
	codeKeyModel     = "key-model" // without a maker's proof that counts
	codeKey          = "key"       // anything else
	codeOwnKey       = "own-key"   // what is locked for this person doesn't open with this security key
)

var keyCodes = []struct {
	err  error
	code string
}{
	{securitykey.ErrCancelled, codeKeyCancelled}, {securitykey.ErrRegistered, codeKeyTwice}, {attest.ErrRegistered, codeKeyTwice},
	{securitykey.ErrUnknown, codeKeyUnknown}, {approval.ErrUnknownKey, codeKeyUnknown}, {securitykey.ErrWrongPIN, codeKeyPIN}, {securitykey.ErrLocked, codeKeyLocked},
	{securitykey.ErrReplug, codeKeyReplug}, {securitykey.ErrNoPIN, codeKeyNoPIN}, {securitykey.ErrFewTries, codeKeyFewTries},
	{securitykey.ErrUnfit, codeKeyUnfit}, {access.ErrNoSecret, codeKeyUnfit}, {attest.ErrUnprotected, codeKeyUnfit},
	{securitykey.ErrNoKey, codeKeyNone},
	{attest.ErrOldFirmware, codeKeyFirmware}, {attest.ErrNoFirmware, codeKeyFirmware},
	{attest.ErrFormat, codeKeyModel}, {attest.ErrNoProof, codeKeyModel}, {attest.ErrSelfMade, codeKeyModel}, {attest.ErrProofKind, codeKeyModel},
	{attest.ErrProof, codeKeyModel}, {attest.ErrUnlisted, codeKeyModel}, {attest.ErrWithdrawn, codeKeyModel}, {attest.ErrMaker, codeKeyModel},
	{attest.ErrModel, codeKeyModel}, {attest.ErrCertificate, codeKeyModel},
}

func keyProblem(err error) error {
	for _, k := range keyCodes {
		if errors.Is(err, k.err) {
			if k.code == codeKeyFirmware {
				return &Problem{k.code, firmware(err)}
			}
			return problem(k.code, err)
		}
	}
	return problem(codeKey, err)
}

// touching is the one use of a security key at a time.
type touching struct {
	busy sync.Mutex

	mu   sync.Mutex
	stop context.CancelFunc
	pin  chan []byte // while the app itself asks for the PIN

	phone *phoned // the last one: see phone.go
}

// KeyEvent is what the page hears while a key is in use, only where the app itself talks to it (on
// a Mac): Windows shows its own window.
const KeyEvent = "remote.key"

type KeyAsks struct {
	Do    string `json:"do"` // "which" of several blinking ones, "pin", "touch", "finger", "code" or "" when it is over
	Tries int    `json:"tries,omitempty"`
	// With "code": the 6 digits from the phone. Why the last ones didn't count, or Sent while the server looks at them.
	Why  string `json:"why,omitempty"`
	Sent bool   `json:"sent,omitempty"`
}

const pinTime = 2 * time.Minute

// useKey gives the security key to one caller. It ends with ctx, and with CancelKey.
func (s *Service) useKey(ctx context.Context, use func(context.Context, securitykey.Token) error) error {
	s.touch.busy.Lock()
	defer s.touch.busy.Unlock()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	s.touch.set(stop, nil)
	defer s.touch.set(nil, nil)
	defer s.host.Tell(KeyEvent, KeyAsks{})
	if ctx.Err() != nil {
		return problem(codeKeyCancelled, nil)
	}
	if s.key == nil {
		return problem(codeKey, errors.New("this system has no security keys"))
	}
	if err := use(ctx, s.key); err != nil {
		if _, ok := errors.AsType[*Problem](err); ok {
			return err
		}
		return keyProblem(err)
	}
	return nil
}

func (t *touching) set(stop context.CancelFunc, pin chan []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stop, t.pin = stop, pin
}

// CancelKey ends what a security key or, beside the connections, the phone is just asked for.
func (s *Service) CancelKey() {
	s.touch.mu.Lock()
	defer s.touch.mu.Unlock()
	if s.touch.stop != nil {
		s.touch.stop()
	}
	if s.touch.phone != nil {
		s.touch.phone.stop()
	}
}

// which, askPIN and blink are for the Mac, where the app asks for the PIN.
func (s *Service) which() { s.host.Tell(KeyEvent, KeyAsks{Do: "which"}) }

func (s *Service) askPIN(ctx context.Context, tries int) ([]byte, error) {
	got := make(chan []byte, 1)
	s.touch.mu.Lock()
	s.touch.pin = got
	s.touch.mu.Unlock()
	s.host.Tell(KeyEvent, KeyAsks{Do: "pin", Tries: tries})
	select {
	case p := <-got:
		return p, nil
	case <-ctx.Done():
	case <-time.After(pinTime):
	}
	return nil, securitykey.ErrCancelled
}

func (s *Service) blink(finger bool) {
	do := "touch"
	if finger {
		do = "finger"
	}
	s.host.Tell(KeyEvent, KeyAsks{Do: do})
}

// PIN is the answer to the event "pin", which goes only to the key and is wiped then, or to "code".
func (s *Service) PIN(pin string) {
	s.touch.mu.Lock()
	defer s.touch.mu.Unlock()
	if s.touch.pin != nil {
		s.touch.pin <- []byte(pin)
		s.touch.pin = nil
	}
}

// approve has this person sign v with one of the confirmed security keys. With open the same touch
// also opens the person's own key, for what is locked for it.
// Who has none signs with this computer, and withCode sends that.
func (s *Service) approve(ctx context.Context, r *rights, v text.Approval, open bool) (yes papers.Approval, own hpke.PrivateKey, err error) {
	if s.byCode(r) {
		return s.onComputer(r, v, open)
	}
	keys := access.Keys(r.me)
	if len(keys) == 0 {
		return yes, nil, problem(papers.CodeNoKey, nil)
	}
	var salt *text.Hash
	if open {
		boxes := appside.ByKeys(r.got.Locked)
		if len(boxes) == 0 || r.me.HPKE == nil {
			return yes, nil, problem(codeOwnKey, errors.New("nothing is locked for this person"))
		}
		x, err := appside.SaltOf(boxes[0]) // all keys of a person have the same
		if err != nil {
			return yes, nil, problem(codeOwnKey, err)
		}
		salt = &x
	}
	var signature approval.Signature
	var secret []byte
	err = s.useKey(ctx, func(ctx context.Context, key securitykey.Token) (err error) {
		signature, secret, err = key.Sign(ctx, v, keys, salt)
		return err
	})
	defer clear(secret)
	if err != nil {
		return yes, nil, err
	}
	// The app's own check, as everybody else makes it.
	yes = papers.ByKey(signature)
	if _, err := r.list.Approved(s.policy, r.me, v, yes); err != nil {
		return yes, nil, keyProblem(err)
	}
	if !open {
		return yes, nil, nil
	}
	i := slices.IndexFunc(r.got.Locked, func(l papers.Locked) bool { return bytes.Equal(l.Key, signature.Key[:]) })
	if i < 0 {
		return yes, nil, problem(codeOwnKey, errors.New("nothing is locked for this security key"))
	}
	if own, err = appside.OpenPersonal(r.got.Locked[i], secret, *r.me.HPKE); err != nil {
		return yes, nil, problem(codeOwnKey, err)
	}
	return yes, own, nil
}

// read reads what the server asks somebody to approve.
func read[T text.Approval](a papers.Asked) (T, error) {
	v, err := text.Read[T](a.Text)
	if err != nil {
		return v, problem(codeServer, err)
	}
	return v, nil
}
