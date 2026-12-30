// Package relay is "proidentity relay": it connects devices, apps and Control, as a process
// and a user of its own. It has no files and no settings. Control opens its ports and hands
// them over, and the tunnel brings the connections of devices outside. Both kinds are the same
// link with the same proofs (links_linux.go).
package relay

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"proidentity/remote/local"
	"proidentity/remote/sandbox"
	"proidentity/remote/text"
)

type relay struct {
	own     string // the address of the port that it opens itself, only in Docker
	control string // the socket on which Control takes links
	agents  string // the one on which it takes those without a certificate
	locked  bool

	mu       sync.Mutex
	tunnel   int // the tunnel's user number, as Control says it
	ports    map[local.Socket]*net.TCPListener
	conns    map[net.Conn]*visit
	key      *key                 // nil until Control has given it. Then nobody gets in
	meetings map[text.ID]*meeting // by session
	changed  chan struct{}
	minute   time.Time // since when it has counted the new connections
	recent   map[string]int
	routers  []netip.Addr // nobody connects from there: Control says which ones they are
}

// Run ends when Control wants a new start.
func Run(run string) error {
	r := &relay{own: os.Getenv("PROIDENTITY_RELAY_LISTEN"), control: local.LinkPath(run), agents: local.DoorPath(run), tunnel: -1, ports: map[local.Socket]*net.TCPListener{},
		conns: map[net.Conn]*visit{}, meetings: map[text.ID]*meeting{}, changed: make(chan struct{}, 1)}
	if r.own != "" {
		if err := checkBind(os.Getenv("PROIDENTITY_REMOTE_BIND")); err != nil {
			return err
		}
	}
	build, err := local.Build()
	if err != nil {
		return err
	}
	local.LimitMemory()
	outside := r.folder(run)
	time.Now().Local().Zone() // reads a file
	if r.own == "" {
		r.lock()
	}
	go r.fromTunnel(outside)
	return (&local.Program{Run: run, Build: build, Open: r.open, Handle: r.handle, State: r.state, Idle: r.idle, Changed: r.changed}).Serve()
}

// checkBind holds back a port that the whole internet could reach (section 4 of the rules).
func checkBind(s string) error {
	a, err := netip.ParseAddr(s)
	shared := netip.MustParsePrefix("100.64.0.0/10") // of internet providers, also used by VPNs
	if err != nil || !(a.IsPrivate() || a.IsLoopback() || shared.Contains(a)) {
		return fmt.Errorf("PROIDENTITY_REMOTE_BIND must be this machine's address in the local network or in a VPN, not %q", s)
	}
	return nil
}

func (r *relay) lock() {
	if !r.locked {
		sandbox.Must(true)
		r.locked = true
	}
}

// folder waits until Control has made the folder for the socket of the tunnel.
func (r *relay) folder(run string) *net.UnixListener {
	for said := false; ; time.Sleep(time.Second) {
		l, err := local.ListenAny("unix", local.RelayPath(run))
		if err == nil {
			return l
		}
		if !said {
			fmt.Println("waiting for the server program:", err)
			said = true
		}
	}
}

func (r *relay) open() (fds []int, s []local.Socket) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for socket, p := range r.ports {
		if !socket.Own {
			fds, s = append(fds, local.Number(p)), append(s, socket)
		}
	}
	return fds, s
}

func (r *relay) handle(m local.Message, fds []int) error {
	switch m.Do {
	case "hello":
		r.mu.Lock()
		r.tunnel = m.Tunnel
		r.mu.Unlock()
	case "key":
		k, err := openKey(m.Relay)
		if err != nil {
			return err
		}
		r.mu.Lock()
		r.key = k
		r.mu.Unlock()
	case "routers":
		r.mu.Lock()
		r.routers = m.Routers
		r.mu.Unlock()
	case "cut":
		r.cut(m.IDs)
	case "listen":
		return r.listen(m.Sockets, fds)
	case "unlisten":
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, s := range m.Sockets {
			if p := r.ports[s]; p != nil {
				p.Close()
				delete(r.ports, s)
			}
		}
	default:
		local.CloseAll(fds)
		return fmt.Errorf("unknown message %q", m.Do)
	}
	return nil
}

func (r *relay) listen(sockets []local.Socket, fds []int) (err error) {
	// Its own ports first: after that it locks itself, and only then strangers can send
	// something, on any port.
	opened := map[local.Socket]int{}
	for _, s := range sockets {
		if s.Own && !r.locked {
			at, e := netip.ParseAddrPort(r.own)
			if e == nil {
				opened[s], e = local.Open(local.Socket{Net: s.Net, Addr: at})
			}
			if e != nil {
				err = errors.Join(err, fmt.Errorf("PROIDENTITY_RELAY_LISTEN: %w", e))
			}
		}
	}
	if err == nil && !r.locked && len(opened) == 0 {
		err = errors.New("Control hasn't named the ports in the container")
	}
	if err != nil {
		local.CloseAll(fds)
		for _, fd := range opened {
			local.CloseAll([]int{fd})
		}
		return err
	}
	r.lock()
	for _, s := range sockets {
		fd, ok := opened[s]
		if !s.Own && len(fds) > 0 {
			fd, fds, ok = fds[0], fds[1:], true
		}
		if ok {
			err = errors.Join(err, r.start(s, fd))
		}
	}
	return err
}

func (r *relay) start(s local.Socket, fd int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ports[s] != nil {
		local.CloseAll([]int{fd})
		return nil // it has this one already
	}
	l, err := local.TCP(fd)
	if err != nil {
		return err
	}
	r.ports[s] = l
	go func() {
		for {
			c, err := l.AcceptTCP()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				time.Sleep(50 * time.Millisecond) // no more open files, for example
				continue
			}
			go r.link(c, text.ID{})
		}
	}()
	return nil
}

// fromTunnel accepts only the tunnel, nobody else on this machine. It says first which device it brings: the one whose key WireGuard has
// verified.
func (r *relay) fromTunnel(l *net.UnixListener) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		user, err := local.User(c)
		r.mu.Lock()
		ours := err == nil && user == r.tunnel
		r.mu.Unlock()
		if !ours {
			c.Close()
			continue
		}
		go func() {
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			device, err := local.ReadHeader(c)
			if err != nil || device == (text.ID{}) || c.SetReadDeadline(time.Time{}) != nil {
				c.Close()
				return
			}
			r.link(c, device)
		}()
	}
}

func (r *relay) state() (m local.Message) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for s := range r.ports {
		m.Sockets = append(m.Sockets, s)
	}
	m.Conns = len(r.conns)
	for id, meeting := range r.meetings {
		if meeting.running {
			m.Sessions = append(m.Sessions, id)
		}
	}
	return m
}

func (r *relay) idle() {
	r.mu.Lock()
	defer r.mu.Unlock()
	own := false
	for s, p := range r.ports {
		p.Close()
		delete(r.ports, s)
		own = own || s.Own
	}
	for c := range r.conns {
		c.Close()
	}
	r.key = nil
	if own {
		os.Exit(0) // locked, it couldn't open them again. Docker starts the container again
	}
}
