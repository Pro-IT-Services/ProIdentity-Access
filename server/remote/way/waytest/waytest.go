// Package waytest is a server for tests of app and agent: keys that are thrown away, a relay
// on this computer, and Control as the handlers that the test gives it. No program may ever
// import it (TestOnlyInTests).
package waytest

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"proidentity/remote/appside"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
	"proidentity/remote/way"
)

type Server struct {
	papers.Server
	papers.Working
	Private papers.Private
	Tunnel  []byte // the private key of its tunnel for devices outside
	// Control answers the requests of one app or agent. Set it before anybody connects.
	Control func(link.Identity) http.Handler
	// Address is where its relay answers. A test of the real relay names that one instead.
	Address string
	// What relay and Control prove themselves with.
	RelaySide, ControlSide link.Config

	authority link.Authority
	secret    appside.MainKey
	mu        sync.Mutex
	waiting   map[text.ID]chan net.Conn
	keys      map[text.ID]text.Pair // of all apps and devices
}

func New(t testing.TB) *Server {
	secret, tunnel := appside.NewMainKey(), vectors.Must(ecdh.X25519().GenerateKey(rand.Reader))
	mainKey := vectors.Must(secret.Key())
	private, list, err := papers.NewList(mainKey, papers.NewID(), 1, text.WireGuardKey(tunnel.PublicKey().Bytes()), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Server: papers.Server{MainKey: vectors.Must(mainKey.Public()), Papers: []text.Signed{list}}, Private: private, Tunnel: tunnel.Bytes(), secret: secret,
		waiting: map[text.ID]chan net.Conn{}, keys: map[text.ID]text.Pair{}}
	s.Working = vectors.Must(s.Server.Working())
	s.authority = vectors.Must(private.AuthorityOf(s.Working))
	s.RelaySide = s.side(link.Identity{Role: link.Relay, ID: s.List.Relay}, private.Relay)
	s.ControlSide = s.side(link.Identity{Role: link.Control, ID: s.List.Control}, private.Control)
	l := vectors.Must(net.Listen("tcp", "127.0.0.1:0"))
	s.Address = l.Addr().String()
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			go s.serve(c)
		}
	}()
	return s
}

func (s *Server) side(id link.Identity, seeds sign.Seeds) link.Config {
	k := vectors.Must(seeds.Key())
	pq, classic, err := s.authority.Issue(id, "", vectors.Must(k.Public()), time.Now())
	if err != nil {
		panic(err)
	}
	return link.Config{Self: id, PQ: pq, Classic: classic, Key: k, Trust: s.Trust}
}

// App is a new app that is signed in, with its keys hash.
func (s *Server) App(computer string) (way.Way, text.Hash) {
	k := vectors.Must(sign.NewKey())
	w := s.issue(link.App, computer, k)
	return w, vectors.Must(text.Sum(text.KeyApp{MainKey: s.Working.MainKey, Keys: vectors.Must(k.Public())}))
}

// Agent is a new device that is accepted, with its keys.
func (s *Server) Agent() (way.Way, text.KeyAgent) {
	k := vectors.Must(sign.NewKey())
	keys := text.KeyAgent{MainKey: s.Working.MainKey, Keys: vectors.Must(k.Public())}
	rand.Read(keys.HPKE[:])
	rand.Read(keys.WireGuard[:])
	return s.issue(link.Agent, "", k), keys
}

func (s *Server) issue(role link.Role, computer string, k sign.Key) way.Way {
	id, public := papers.NewID(), vectors.Must(k.Public())
	pq, classic, err := s.authority.Issue(link.Identity{Role: role, ID: id}, computer, public, time.Now())
	if err != nil {
		panic(err)
	}
	s.mu.Lock()
	s.keys[id] = public
	s.mu.Unlock()
	return vectors.Must(way.New(s.Working, k, text.Certificates{PQ: pq, Classic: classic, Relay: s.List.Relay, Control: s.List.Control, Addresses: []string{s.Address}}))
}

// Ticket is one for a terminal of this app on this device.
func (s *Server) Ticket(app way.Way, appKeys text.Hash, agent way.Way, agentKeys text.KeyAgent, value text.Random) papers.Ticket {
	return s.ticket(app, appKeys, agent, agentKeys, value, nil)
}

// WatchTicket is one to watch a running session, also for somebody who may not.
func (s *Server) WatchTicket(app way.Way, appKeys text.Hash, agent way.Way, agentKeys text.KeyAgent, value text.Random, session text.ID) papers.Ticket {
	return s.ticket(app, appKeys, agent, agentKeys, value, &session)
}

func (s *Server) ticket(app way.Way, appKeys text.Hash, agent way.Way, agentKeys text.KeyAgent, value text.Random, watched *text.ID) papers.Ticket {
	now, kind := time.Now(), text.SessionTerminal
	if watched != nil {
		kind = text.SessionWatch
	}
	signed := vectors.Must(vectors.Must(s.Private.Tickets.Key()).Sign(text.TicketSession{MainKey: s.Working.MainKey, List: s.List.Number, Session: papers.NewID(), AgentValue: value,
		Agent: agent.Self.ID, AgentKeys: vectors.Must(text.Sum(agentKeys)), Device: "SRV-TEST", App: app.Self.ID, AppKeys: appKeys, Computer: "PC-TEST",
		Person: "1", Username: "test", Kind: kind, Watched: watched, Made: uint64(now.Unix()), Until: uint64(now.Add(time.Hour).Unix())}))
	return vectors.Must(papers.OpenTicket(s.Working, signed))
}

// serve is the relay, as small as it can be.
func (s *Server) serve(raw net.Conn) {
	ctx := context.Background()
	c, err := link.Server(ctx, raw, s.RelaySide, func(link.Identity) error { return nil })
	if err != nil {
		return
	}
	defer c.Close()
	o, err := link.ReadOpening(c)
	if err != nil {
		return
	}
	if o.Kind == link.ToControl {
		if s.Control == nil {
			_ = link.ControlAway.Send(c, [8]byte{})
			return
		}
		if link.Through.Send(c, [8]byte{1}) != nil {
			return
		}
		if inner, err := link.Server(ctx, c, s.ControlSide, func(link.Identity) error { return nil }); err == nil {
			way.Serve(inner, s.Control(inner.Peer))
		}
		return
	}
	other, first, err := s.meet(c, o)
	if err != nil {
		_ = link.Refused.Send(c, [8]byte{})
		return
	}
	if first {
		return // the second one carries the bytes of both, and closes both
	}
	defer other.Close()
	if errors.Join(link.Through.Send(c, [8]byte{1}), link.Through.Send(other, [8]byte{2})) != nil {
		return
	}
	go func() { _, _ = io.Copy(c, other); c.Close() }()
	_, _ = io.Copy(other, c)
}

func (s *Server) meet(c *link.Conn, o link.Opening) (other net.Conn, first bool, err error) {
	var signed text.Signed
	if err := json.Unmarshal(o.Ticket, &signed); err != nil {
		return nil, false, err
	}
	t, err := papers.OpenTicket(s.Working, signed)
	if err == nil {
		err = t.Fresh(time.Now())
	}
	if err != nil || !t.Names(c.Peer) || t.Session != o.Session {
		return nil, false, errors.New("refused")
	}
	s.mu.Lock()
	ch, ok := s.waiting[t.Session]
	if !ok {
		ch = make(chan net.Conn)
		s.waiting[t.Session] = ch
	}
	s.mu.Unlock()
	if ok {
		return <-ch, false, nil
	}
	ended := make(chan struct{})
	ch <- given{c, ended}
	<-ended
	return nil, true, nil
}

// given keeps the first one's goroutine until the second one has closed the connection.
type given struct {
	net.Conn
	ended chan struct{}
}

func (g given) Close() error {
	defer close(g.ended)
	return g.Conn.Close()
}
