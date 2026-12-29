// Package program is "proidentity tunnel": the isolated WireGuard server for devices outside,
// as a process and a user of its own. It has no files, no settings and no other network than
// its one port. Control gives it key, port and devices, and it passes everything on to the
// relay, over a local socket.
package program

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"proidentity/remote/local"
	"proidentity/remote/sandbox"
	"proidentity/remote/text"
	"proidentity/remote/tunnel"
)

type program struct {
	run    string
	own    string // the address of a port that it opens itself, only in Docker
	memory uint64

	key    local.Key
	port   *net.UDPConn
	socket local.Socket // what port is
	srv    *tunnel.Server
}

// Run ends when Control wants a new start.
func Run(run string) error {
	build, err := local.Build()
	if err != nil {
		return err
	}
	p := &program{run: run, own: os.Getenv("PROIDENTITY_TUNNEL_LISTEN")}
	// The other third is for WireGuard itself, for packets on their way and for Go.
	p.memory = min(local.LimitMemory()/3*2, 512<<20)
	time.Now().Local().Zone() // reads a file
	if p.own == "" {
		sandbox.Must(false)
	}
	return (&local.Program{Run: run, Build: build, Open: p.open, Handle: p.handle, State: p.state, Idle: p.idle}).Serve()
}

func (p *program) open() (fds []int, s []local.Socket) {
	if p.port != nil && !p.socket.Own {
		fds, s = []int{local.Number(p.port)}, []local.Socket{p.socket}
	}
	return fds, s
}

func (p *program) handle(m local.Message, fds []int) error {
	switch m.Do {
	case "hello":
	case "key":
		if m.Key == nil {
			return errors.New("no key")
		}
		if p.key != *m.Key {
			p.close()
			p.key = *m.Key
		}
	case "listen":
		return p.listen(m, fds)
	case "unlisten":
		p.close()
	case "devices":
		if p.srv == nil {
			return errors.New("devices without a port")
		}
		if err := p.srv.SetDevices(m.Devices); err != nil {
			fmt.Println(err) // the others count
		}
	default:
		local.CloseAll(fds)
		return fmt.Errorf("unknown message %q", m.Do)
	}
	return nil
}

func (p *program) listen(m local.Message, fds []int) error {
	if len(m.Sockets) != 1 || p.port != nil {
		local.CloseAll(fds)
		return nil // it has a port, and Control sees that in the answer
	}
	s := m.Sockets[0]
	if s.Own {
		at, err := netip.ParseAddrPort(p.own)
		if err != nil {
			return fmt.Errorf("PROIDENTITY_TUNNEL_LISTEN: %w", err)
		}
		fd, err := local.Open(local.Socket{Net: "udp", Addr: at})
		if err != nil {
			return err
		}
		fds = []int{fd}
		// Until now it has only talked to Control. From here on strangers can send something.
		sandbox.Must(false)
	}
	if len(fds) != 1 {
		local.CloseAll(fds)
		return errors.New("a port without a socket")
	}
	c, err := local.UDP(fds[0])
	if err != nil {
		return err
	}
	inner, err := netip.ParseAddrPort(p.key.Addr)
	if err != nil {
		c.Close()
		return fmt.Errorf("a port without a key: %w", err)
	}
	srv, err := tunnel.NewServer(tunnel.ServerConfig{
		Private: p.key.Private, Bind: tunnel.NewSocketBind(c), Addr: inner.Addr(), Port: inner.Port(),
		Handle: p.pass, Memory: p.memory,
	})
	if err != nil {
		c.Close()
		return err
	}
	p.port, p.socket, p.srv = c, s, srv
	return nil
}

func (p *program) close() {
	if p.srv != nil {
		p.srv.Close()
		p.srv = nil
	}
	if p.port != nil {
		p.port.Close()
		p.port = nil
		if p.socket.Own {
			os.Exit(0) // locked, it couldn't open it again. Docker starts the container again
		}
	}
}

func (p *program) idle() {
	p.close()
	p.key = local.Key{}
}

func (p *program) state() (m local.Message) {
	if p.port != nil {
		m.Sockets = []local.Socket{p.socket}
	}
	if p.srv != nil {
		m.States, _ = p.srv.States()
	}
	return m
}

// pass connects a device with the relay.
func (p *program) pass(from text.ID, c net.Conn) {
	r, err := net.DialTimeout("unix", local.RelayPath(p.run), 5*time.Second)
	if err != nil {
		return
	}
	if err := local.WriteHeader(r, from); err != nil {
		r.Close()
		return
	}
	both(c, r.(*net.UnixConn))
}

type halfCloser interface {
	net.Conn
	CloseWrite() error
}

// both copies in both directions until both are finished or one fails.
func both(a net.Conn, b halfCloser) {
	one := func(dst halfCloser, src net.Conn) {
		buf := make([]byte, 16<<10) // counts against the memory of its device
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if _, err := dst.Write(buf[:n]); err != nil {
					break
				}
			}
			if err == io.EOF && dst.CloseWrite() == nil {
				return
			}
			if err != nil {
				break
			}
		}
		_ = a.Close()
		_ = b.Close()
	}
	var wg sync.WaitGroup
	wg.Go(func() { one(a.(halfCloser), b) })
	one(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
