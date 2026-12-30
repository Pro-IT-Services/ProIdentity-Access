package remote

import (
	"context"
	"errors"
	"time"

	"proidentity/remote/appside"
	"proidentity/remote/link"
	"proidentity/remote/text"
	"proidentity/remote/tunnel"
	"proidentity/remote/way"
)

// An app that doesn't reach the server's private port comes through the tunnel, like a computer outside (agent/outside.go): from home, and
// to a server that has only a public IP address. Nobody sets anything for that. Behind both ways the same relay has to prove itself.

// Tests are faster.
var (
	insideTime = 3 * time.Second // for the private port
	tunnelTime = 5 * time.Second // for the tunnel at each address of its name, and then for the relay behind it
)

// toControl makes the link, and leaves in l the way that it has taken: connections with devices take the same. s.mu is held.
func (s *Service) toControl(ctx context.Context, l *linked) (*link.Conn, error) {
	l.way.Dial, l.way.Patience = nil, insideTime
	c, inside := l.way.ToControl(ctx)
	if !errors.Is(inside, way.NotReached) {
		return c, inside
	}
	l.way.Patience = tunnelTime
	for {
		had := s.outside != nil && !s.outside.Dead()
		if !had {
			s.noTunnel()
			t, err := s.tunnel(ctx, l)
			if t == nil {
				return nil, errors.Join(err, inside)
			}
			s.outside = t
		}
		l.way.Dial = s.outside.DialContext
		if c, err := l.way.ToControl(ctx); err == nil {
			return c, nil
		} else if !had || ctx.Err() != nil {
			return nil, errors.Join(err, inside)
		}
		s.noTunnel() // the server may have forgotten its place
	}
}

// noTunnel closes it. s.mu is held.
func (s *Service) noTunnel() {
	if s.outside != nil {
		s.outside.Close()
	}
	s.outside = nil
}

// tunnel asks for a place, on the same way and with the same proof as for the certificate, and connects.
func (s *Service) tunnel(ctx context.Context, l *linked) (*tunnel.Client, error) {
	may := func(address string) error { return s.mayGoTo(l.SignIn, address) }
	t, err := appside.Outside(ctx, l.working, l.way.Key, l.me.ID, l.Device, tunnelTime, may, func(q text.Signed) (reply text.Signed, err error) {
		err = coded(l.Client.Ask("/remote/app/tunnel", q, &reply))
		return reply, err
	})
	if errors.Is(err, appside.ErrBlocked) {
		err = problem(codeTunnel, err)
	}
	return t, err
}
