package remote

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/access"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/agent/through"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// target is a device without a program of ours, as the server knows it.
type target struct {
	papers.Device
	hash text.Hash
	lie  func(*text.LinkSeen) // a hacked device in between
}

func (x *target) is(s *standIn) access.Target { return must(s.list.Target(x.Entry, x.Found)) }

func (s *standIn) targetByID(id text.ID) *target {
	if i := slices.IndexFunc(s.targets, func(x *target) bool { return x.ID == id }); i >= 0 {
		return s.targets[i]
	}
	return nil
}

func (s *standIn) between(x *target) *device { return s.byID(x.Through) }

// behind are those that this device reaches. It checks them itself.
func (s *standIn) behind(d *device) (list []access.Target) {
	for _, x := range s.targets {
		if x.Through == d.ID {
			t := x.is(s)
			if err := t.SeenBy(d.keys); err != nil {
				s.t.Errorf("what the app has signed for %q: %v", x.Name, err)
			}
			list = append(list, t)
		}
	}
	return list
}

// withTargets adds them to a list of devices, and the ones that reach them.
func (s *standIn) withTargets(list []papers.Device, person string) []papers.Device {
	for _, x := range s.targets {
		if _, in := s.list.Person(person); !in {
			continue
		}
		d := s.between(x)
		x.Connected, x.LastSeen = d.Connected, d.LastSeen
		if !slices.ContainsFunc(list, func(o papers.Device) bool { return o.ID == d.ID }) {
			list = append(list, d.Device)
		}
		list = append(list, x.Device)
	}
	return list
}

// newTargets takes those of a step. Those that aren't in the list any more go.
func (s *standIn) newTargets(entries []papers.Bytes) {
	for _, b := range entries {
		t := must(s.list.Target(b, nil))
		i := slices.IndexFunc(s.devices, func(d *device) bool { return must(text.Sum(d.keys)) == t.Through })
		if i < 0 {
			s.t.Error("nobody knows the device that shall reach this one")
			continue
		}
		s.targets = slices.DeleteFunc(s.targets, func(x *target) bool { return x.ID == t.ID })
		s.targets = append(s.targets, &target{hash: t.Stands.Keys, Device: papers.Device{ID: t.ID, Name: t.Name, Through: s.devices[i].ID, Entry: b}})
	}
	s.targets = slices.DeleteFunc(s.targets, func(x *target) bool {
		return !slices.ContainsFunc(s.list.Devices, func(h text.AccessDeviceHash) bool { return h.Keys == x.hash })
	})
}

const (
	switchAddress  = "192.0.2.7"
	nasAddress     = "192.0.2.44"
	printerAddress = "192.0.2.8"
	ownAddress     = "192.0.2.1" // of the device in between
)

// dialer is that of every device in between. Its network is made up.
func (s *standIn) dialer() through.Dialer {
	return through.Dialer{Own: func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr(ownAddress)}, nil },
		Lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if a := s.names[name]; a != "" {
				return []netip.Addr{netip.MustParseAddr(a)}, nil
			}
			return nil, errors.New("no such name")
		},
		Connect: func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
			s.mu.Lock()
			real := s.net[to.String()]
			s.mu.Unlock()
			if real == "" {
				return nil, errors.New("connection refused")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", real)
		}}
}

func (s *standIn) targetCalls(call func(string, func(http.ResponseWriter, *http.Request, appOf))) {
	one := func(pattern string, f func(http.ResponseWriter, *http.Request, *target)) {
		call(pattern, func(w http.ResponseWriter, r *http.Request, a appOf) {
			x := s.targetByID(must(text.ParseID(r.PathValue("id"))))
			if p, _ := s.list.Person(a.ID); x == nil || !p.Manages {
				refuse(w, 403, papers.CodeNotAllowed)
				return
			}
			f(w, r, x)
		})
	}
	one("POST /v1/app/targets/{id}/look", func(w http.ResponseWriter, _ *http.Request, x *target) {
		d, t := s.between(x), x.is(s)
		s.mu.Unlock() // the network needs it
		f, err := s.dialer().Look(context.Background(), t)
		s.mu.Lock()
		out := papers.Seen{Target: x.ID}
		if e, ok := errors.AsType[*through.Trouble](err); ok {
			out.Why = e.Why
		} else {
			seen := text.LinkSeen{MainKey: t.MainKey, Agent: t.Through, Found: f}
			if x.lie != nil {
				x.lie(&seen)
			}
			signed := must(d.way.Key.Sign(seen))
			out.Seen = &signed
		}
		answer(w, out)
	})
	one("POST /v1/app/targets/{id}/found", func(w http.ResponseWriter, r *http.Request, x *target) {
		f, ok := got[text.Signed](w, r)
		if !ok {
			return
		}
		if _, err := s.list.Target(x.Entry, &f); err != nil || x.Found != nil {
			s.t.Log("what was found is refused:", err)
			refuse(w, 409, papers.CodeInvalid)
			return
		}
		x.Found = &f
		w.WriteHeader(204)
	})
}

// at puts a web server at an address of the network. old: as switches of 2010 are.
func (s *standIn) at(address string, h http.Handler, encrypted, old bool) {
	w := httptest.NewUnstartedServer(h)
	w.Config.ErrorLog = log.New(io.Discard, "", 0)
	if encrypted {
		k := must(rsa.GenerateKey(rand.Reader, 2048))
		c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "switch"}, NotAfter: time.Now().Add(-time.Hour)}
		w.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{must(x509.CreateCertificate(rand.Reader, c, c, k.Public(), k))}, PrivateKey: k}}}
		if old {
			w.TLS.MinVersion, w.TLS.MaxVersion, w.TLS.CipherSuites = tls.VersionTLS10, tls.VersionTLS10, []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}
		}
		w.StartTLS()
	} else {
		w.Start()
	}
	s.t.Cleanup(w.Close)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.net[address] = w.Listener.Addr().String()
}

// opens puts something that takes connections at an address of the network.
func (s *standIn) opens(address string, serve func(net.Conn)) {
	l := must(net.Listen("tcp", "127.0.0.1:0"))
	s.t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.net[address] = l.Addr().String()
}

// sshAt puts an SSH server at an address of the network.
func (s *standIn) sshAt(address string, f *faketarget.Server) {
	f.Host, f.User, f.Password = []ssh.Signer{faketarget.NewKey()}, "admin", password
	s.opens(address, func(c net.Conn) {
		defer c.Close()
		x := must(f.Dial(context.Background()))
		defer x.Close()
		go func() { _, _ = io.Copy(x, c); x.Close() }()
		_, _ = io.Copy(c, x)
	})
}

var oldSSH = ssh.Config{KeyExchanges: []string{"diffie-hellman-group1-sha1"}, Ciphers: []string{"3des-cbc"}, MACs: []string{"hmac-sha1"}}
