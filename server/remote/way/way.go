// Package way is how apps and agents get to Control and to each other: always to the relay
// first, and through it with a second link that the relay can't read.
package way

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Way belongs to one app or agent and ends with its certificates.
type Way struct {
	link.Config
	Relay, Control link.Identity
	Addresses      []string // of the relay, "192.0.2.10:7443"
	// Dial is another way to the relay than its private port: the tunnel of an app or a computer outside (tunnel.Client.DialContext). Then Addresses
	// aren't tried. Whatever goes through it is the same as inside, and proven in the same way.
	Dial func(context.Context) (net.Conn, error)
	// Patience is how long it waits for the relay. 0: dialTime.
	Patience time.Duration
	mainKey  text.Fingerprint
}

// NotReached: none of the addresses has the relay behind it, so perhaps this computer isn't in the company's network.
var NotReached = errors.New("nobody answers at the server's private port")

// New makes a way from the answer to a question for certificates.
func New(w papers.Working, key sign.Key, c text.Certificates) (Way, error) {
	self, err := w.Trust.Identity(c.PQ, time.Now())
	if err != nil {
		return Way{}, err
	}
	// The answer is signed, but the list decides who relay and Control are.
	if c.Relay != w.List.Relay || c.Control != w.List.Control {
		return Way{}, errors.New("way: the answer names another relay or Control than the list of working keys")
	}
	return Way{link.Config{Self: self, PQ: c.PQ, Classic: c.Classic, Key: key, Trust: w.Trust},
		link.Identity{Role: link.Relay, ID: c.Relay}, link.Identity{Role: link.Control, ID: c.Control}, c.Addresses, nil, 0, w.MainKey}, nil
}

const (
	dialTime = 10 * time.Second
	// openTime is a little longer than the 30 seconds that the relay waits for the other side.
	openTime = 35 * time.Second
)

// ToControl is a link with Control itself. For requests over it: Requests and Serve.
func (w Way) ToControl(ctx context.Context) (*link.Conn, error) {
	c, err := w.open(ctx, link.Opening{Kind: link.ToControl})
	if err != nil {
		return nil, err
	}
	return link.Client(ctx, c, w.Config, w.Control)
}

// ToAgent is for the app: a link with the device of this ticket. keys are the device's as
// this app has remembered them, not as the server says them now.
func (w Way) ToAgent(ctx context.Context, t papers.Ticket, keys text.KeyAgent) (*link.Conn, error) {
	if err := t.ForApp(w.Self.ID, t.Agent, keys); err != nil {
		return nil, err
	}
	raw, err := w.other(ctx, t)
	if err != nil {
		return nil, err
	}
	c, err := link.Client(ctx, raw, w.Config, link.Identity{Role: link.Agent, ID: t.Agent})
	if err != nil {
		return nil, err
	}
	if c.Keys != keys.Keys {
		c.Close()
		return nil, errors.New("way: the device has other keys than the remembered ones")
	}
	return c, nil
}

// ToApp is for the agent: a link with the app of this ticket. The caller has checked it with
// Ticket.ForAgent.
func (w Way) ToApp(ctx context.Context, t papers.Ticket) (*link.Conn, error) {
	raw, err := w.other(ctx, t)
	if err != nil {
		return nil, err
	}
	app := link.Identity{Role: link.App, ID: t.App}
	c, err := link.Server(ctx, raw, w.Config, func(who link.Identity) error {
		if who != app {
			return fmt.Errorf("this is %v, expected %v", who, app)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if sum, err := text.Sum(text.KeyApp{MainKey: w.mainKey, Keys: c.Keys}); err != nil || sum != t.AppKeys {
		c.Close()
		return nil, errors.New("way: the app has other keys than the ticket names")
	}
	return c, nil
}

func (w Way) other(ctx context.Context, t papers.Ticket) (net.Conn, error) {
	b, err := json.Marshal(t.Signed)
	if err != nil {
		return nil, err
	}
	return w.open(ctx, link.Opening{Kind: link.ToTicket, Session: t.Session, Ticket: b})
}

func (w Way) open(ctx context.Context, o link.Opening) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, openTime)
	defer cancel()
	c, err := w.relay(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err = o.Send(c); err == nil {
		_, err = link.ReadOpened(c)
	}
	if err == nil && !stop() {
		err = context.Cause(ctx)
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// Reaches says whether the relay is there now.
func (w Way) Reaches(ctx context.Context) error {
	c, err := w.relay(ctx)
	if err == nil {
		c.Close()
	}
	return err
}

// relay tries all addresses at once. The first one with the right relay behind it wins.
func (w Way) relay(ctx context.Context) (*link.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(w.Patience, dialTime))
	defer cancel()
	if w.Dial != nil {
		raw, err := w.Dial(ctx)
		if err != nil {
			return nil, err
		}
		return link.Client(ctx, raw, w.Config, w.Relay)
	}
	type result struct {
		c   *link.Conn
		err error
	}
	results := make(chan result, len(w.Addresses))
	for _, a := range w.Addresses {
		go func() {
			raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", a)
			if err != nil {
				results <- result{nil, err}
				return
			}
			c, err := link.Client(ctx, raw, w.Config, w.Relay)
			results <- result{c, err}
		}()
	}
	err := errors.New("way: the server has named no address of its relay")
	for i := range w.Addresses {
		r := <-results
		if r.err != nil {
			err = r.err
			continue
		}
		go func() { // the slower ones
			for range len(w.Addresses) - i - 1 {
				if r := <-results; r.c != nil {
					r.c.Close()
				}
			}
		}()
		return r.c, nil
	}
	return nil, fmt.Errorf("%w: %w", NotReached, err)
}
