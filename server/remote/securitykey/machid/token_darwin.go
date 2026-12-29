package machid

import (
	"context"
	"errors"
	"time"

	"proidentity/remote/approval"
	"proidentity/remote/securitykey"
	"proidentity/remote/securitykey/ctap"
	"proidentity/remote/text"
)

// Token is a securitykey.Token: whichever key is plugged in now. macOS has no window for a key
// under our name, so the app asks for the PIN itself.
type Token struct {
	// Which is called when several keys blink, and the one counts that somebody touches.
	Which func()
	// AskPIN and Touch are as in ctap.Client. AskPIN has to end with ctx.
	AskPIN func(ctx context.Context, tries int) ([]byte, error)
	Touch  func(finger bool)
}

const limit = 2 * time.Minute

func (t Token) Register(ctx context.Context, v text.ApprovalRegisterKey, known [][]byte) (object []byte, err error) {
	err = t.with(ctx, func(ctx context.Context, c *ctap.Client) error {
		object, err = c.Register(ctx, v, known)
		return err
	})
	return object, err
}

func (t Token) Sign(ctx context.Context, v text.Approval, keys []approval.Key, salt *text.Hash) (s approval.Signature, secret []byte, err error) {
	err = t.with(ctx, func(ctx context.Context, c *ctap.Client) error {
		s, secret, err = c.Sign(ctx, v, keys, salt)
		return err
	})
	return s, secret, err
}

func (t Token) with(ctx context.Context, f func(context.Context, *ctap.Client) error) error {
	ctx, stop := context.WithTimeout(ctx, limit)
	defer stop()
	list, err := List()
	if err != nil {
		return err
	}
	var all []*ctap.Client
	err = securitykey.ErrNoKey
	for _, d := range list { // one that another program is using just now doesn't count
		var usb *Conn
		if usb, err = Open(d.ID); err != nil {
			continue
		}
		var c *ctap.Client
		if c, err = ctap.Open(usb); err != nil {
			usb.Close()
			continue
		}
		all = append(all, c)
	}
	if len(all) == 0 {
		return err
	}
	c := all[0]
	if len(all) > 1 {
		t.Which()
		if c, err = ctap.Choose(ctx, all); err != nil {
			return err
		}
	}
	defer c.Close()
	c.AskPIN, c.Touch = func(tries int) ([]byte, error) { return t.AskPIN(ctx, tries) }, t.Touch
	if err = f(ctx, c); err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		err = securitykey.ErrCancelled
	}
	return err
}
