package ipc

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	// maxMessage is the longest request line.
	maxMessage = 1 << 20
	// maxUserConns is how many connections one user may have. The app uses one.
	maxUserConns = 16
)

// Variables for tests.
var (
	listen = Listen
	// Another program can hold the service's address, by accident or on purpose,
	// so Start keeps trying for a while.
	listenFor     = 5 * time.Minute
	listenRetry   = 2 * time.Second
	peerPrincipal = PeerPrincipal
)

// Handler is implemented by the daemon to handle RPC calls.
type Handler interface {
	ListTunnels(principal Principal) ([]TunnelInfo, error)
	ImportTunnel(principal Principal, name, configContent string) (*TunnelInfo, error)
	ImportEphemeralTunnel(principal Principal, name, configContent string) (*TunnelInfo, error)
	ExportTunnel(principal Principal, id string) (*ImportParams, error)
	DeleteTunnel(principal Principal, id string) error
	ConnectTunnel(principal Principal, id string) error
	DisconnectTunnel(principal Principal, id string) error
	GetStats(principal Principal, id string) (*StatsInfo, error)
	DaemonStatus() (*StatusResult, error)
	SetEncryptionKey(principal Principal, key []byte) error

	ConnectOpenVPN(principal Principal, p OpenVPNConnectParams) (*OpenVPNStatus, error)
	DisconnectOpenVPN(principal Principal, id string) error
	ListOpenVPN(principal Principal) ([]OpenVPNStatus, error)
}

// UpdateHandler checks for and installs client updates with system rights.
type UpdateHandler interface {
	CheckUpdate(principal Principal, serverURL string) (*UpdateState, error)
	InstallUpdate(principal Principal, serverURL string) error
	UpdateStatus(principal Principal) UpdateState
	SnoozeUpdate(principal Principal, version string) error
}

// Server listens on the IPC socket and dispatches RPC calls to a Handler.
type Server struct {
	handler Handler
	updater UpdateHandler
	token   string // optional legacy session auth token

	mu       sync.RWMutex
	listener net.Listener
	clients  map[*client]bool
	conns    map[string]int // open connections by user ID, also ones that said nothing yet

	stopped  chan struct{}
	stopOnce sync.Once
}

// NewServer creates a new IPC server backed by the given handler.
func NewServer(h Handler, token string) *Server {
	return &Server{
		handler: h,
		token:   token,
		clients: make(map[*client]bool),
		conns:   make(map[string]int),
		stopped: make(chan struct{}),
	}
}

// SetUpdater enables the update.* methods.
func (s *Server) SetUpdater(u UpdateHandler) { s.updater = u }

// ConnectedPrincipals lists the users with a GUI connected right now.
func (s *Server) ConnectedPrincipals() []Principal {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[string]bool{}
	var out []Principal
	for c := range s.clients {
		p := c.principal
		if p.Valid() && !seen[p.UserID] {
			seen[p.UserID] = true
			out = append(out, p)
		}
	}
	return out
}

// Start begins listening and serving connections. It waits while the address is
// taken, for a few minutes, and returns net.ErrClosed if Stop ends that.
func (s *Server) Start() error {
	l, err := s.openListener()
	if err != nil {
		return fmt.Errorf("ipc listen: %w", err)
	}
	s.mu.Lock()
	s.listener = l
	s.mu.Unlock()
	select {
	case <-s.stopped: // while it was opening
		l.Close()
		return fmt.Errorf("ipc listen: %w", net.ErrClosed)
	default:
	}
	log.Printf("IPC server listening on %s", SocketPath())
	go s.acceptLoop(l)
	return nil
}

func (s *Server) openListener() (net.Listener, error) {
	giveUp := time.Now().Add(listenFor)
	for try := 1; ; try++ {
		l, err := listen()
		if err == nil {
			return l, nil
		}
		if time.Now().After(giveUp) {
			return nil, err
		}
		if try == 1 {
			log.Printf("ipc: can't open %s, another program may be using it. Trying again for %s: %v", SocketPath(), listenFor, err)
		}
		select {
		case <-s.stopped:
			return nil, net.ErrClosed
		case <-time.After(listenRetry):
		}
	}
}

// Stop closes the listener and all active connections.
func (s *Server) Stop() {
	s.stopOnce.Do(func() { close(s.stopped) })
	s.mu.Lock()
	l := s.listener
	clients := make([]*client, 0, len(s.clients))
	for c := range s.clients {
		clients = append(clients, c)
	}
	s.mu.Unlock()
	if l != nil {
		l.Close()
	}
	for _, c := range clients {
		c.close()
	}
}

// Broadcast pushes an event to GUI clients owned by the same OS user.
func (s *Server) Broadcast(evt Event) {
	data, err := json.Marshal(evt)
	if err != nil {
		return
	}
	data = append(data, '\n')

	s.mu.RLock()
	defer s.mu.RUnlock()
	for c := range s.clients {
		if eventVisibleToPrincipal(evt, c.principal) {
			c.send(data)
		}
	}
}

func (s *Server) acceptLoop(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return // listener closed
		}
		go s.serveConn(conn)
	}
}

// admit counts a new connection of userID, unless there are too many already.
func (s *Server) admit(userID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns[userID] >= maxUserConns {
		return false
	}
	s.conns[userID]++
	return true
}

func (s *Server) release(c *client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.clients, c)
	if id := c.principal.UserID; s.conns[id] > 1 {
		s.conns[id]--
	} else {
		delete(s.conns, id)
	}
}

func (s *Server) serveConn(conn net.Conn) {
	defer conn.Close()

	principal, err := peerPrincipal(conn)
	if err != nil || !principal.Valid() {
		log.Printf("ipc: rejected connection: unable to identify peer: %v", err)
		conn.Write([]byte("DENIED\n")) //nolint:errcheck
		return
	}
	if !s.admit(principal.UserID) {
		log.Printf("ipc: rejected connection: %s already has %d", principal.Username, maxUserConns)
		conn.Write([]byte("DENIED\n")) //nolint:errcheck
		return
	}
	c := newClient(conn, principal)
	defer s.release(c)
	defer c.close()

	// Small until a longer request arrives: anyone can open a connection.
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 4<<10), maxMessage)

	firstLine := true
	registered := false
	register := func() {
		if registered {
			return
		}
		s.mu.Lock()
		s.clients[c] = true
		s.mu.Unlock()
		registered = true
	}
	for scanner.Scan() {
		line := scanner.Bytes()
		if firstLine {
			firstLine = false
			if handled, ok := s.handleOptionalAuthLine(conn, line); handled {
				if !ok {
					return
				}
				register()
				continue
			}
		}
		register()
		c.respond(s.dispatchLine(line, principal))
	}
}

func (s *Server) handleOptionalAuthLine(conn net.Conn, line []byte) (handled bool, ok bool) {
	text := strings.TrimSpace(string(line))
	if !strings.HasPrefix(text, "AUTH ") {
		return false, true
	}
	if s.token == "" {
		conn.Write([]byte("OK\n")) //nolint:errcheck
		return true, true
	}
	var presented string
	if _, err := fmt.Sscanf(text, "AUTH %s", &presented); err != nil ||
		subtle.ConstantTimeCompare([]byte(presented), []byte(s.token)) != 1 {
		log.Printf("ipc: rejected connection: bad auth token")
		conn.Write([]byte("DENIED\n")) //nolint:errcheck
		return true, false
	}
	conn.Write([]byte("OK\n")) //nolint:errcheck
	return true, true
}

func (s *Server) dispatchLine(line []byte, principal Principal) Response {
	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		return Response{
			Error: &RPCError{Code: ErrCodeBadParams, Message: "invalid JSON"},
			ID:    0,
		}
	}
	return s.dispatch(req, principal)
}

func (s *Server) dispatch(req Request, principal Principal) Response {
	switch req.Method {
	case MethodListTunnels:
		tunnels, err := s.handler.ListTunnels(principal)
		if err != nil {
			return errResponse(req.ID, ErrCodeInternal, err.Error())
		}
		return okResponse(req.ID, tunnels)

	case MethodImportTunnel:
		var p ImportParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResponse(req.ID, ErrCodeBadParams, "bad params")
		}
		t, err := s.handler.ImportTunnel(principal, p.Name, p.ConfigContent)
		if err != nil {
			return errResponse(req.ID, ErrCodeInternal, err.Error())
		}
		return okResponse(req.ID, t)

	case MethodImportEphemeral:
		var p ImportParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResponse(req.ID, ErrCodeBadParams, "bad params")
		}
		t, err := s.handler.ImportEphemeralTunnel(principal, p.Name, p.ConfigContent)
		if err != nil {
			return errResponse(req.ID, ErrCodeInternal, err.Error())
		}
		return okResponse(req.ID, t)

	case MethodExportTunnel:
		var p TunnelIDParam
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResponse(req.ID, ErrCodeBadParams, "bad params")
		}
		t, err := s.handler.ExportTunnel(principal, p.ID)
		if err != nil {
			return errResponse(req.ID, ErrCodeTunnelError, err.Error())
		}
		return okResponse(req.ID, t)

	case MethodDeleteTunnel:
		var p TunnelIDParam
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResponse(req.ID, ErrCodeBadParams, "bad params")
		}
		if err := s.handler.DeleteTunnel(principal, p.ID); err != nil {
			return errResponse(req.ID, ErrCodeTunnelError, err.Error())
		}
		return okResponse(req.ID, true)

	case MethodConnectTunnel:
		var p TunnelIDParam
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResponse(req.ID, ErrCodeBadParams, "bad params")
		}
		if err := s.handler.ConnectTunnel(principal, p.ID); err != nil {
			return errResponse(req.ID, ErrCodeTunnelError, err.Error())
		}
		return okResponse(req.ID, true)

	case MethodDisconnect:
		var p TunnelIDParam
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResponse(req.ID, ErrCodeBadParams, "bad params")
		}
		if err := s.handler.DisconnectTunnel(principal, p.ID); err != nil {
			return errResponse(req.ID, ErrCodeTunnelError, err.Error())
		}
		return okResponse(req.ID, true)

	case MethodGetStats:
		var p TunnelIDParam
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResponse(req.ID, ErrCodeBadParams, "bad params")
		}
		stats, err := s.handler.GetStats(principal, p.ID)
		if err != nil {
			return errResponse(req.ID, ErrCodeTunnelError, err.Error())
		}
		return okResponse(req.ID, stats)

	case MethodDaemonStatus:
		status, err := s.handler.DaemonStatus()
		if err != nil {
			return errResponse(req.ID, ErrCodeInternal, err.Error())
		}
		return okResponse(req.ID, status)

	case MethodSetEncryptionKey:
		var p SetEncryptionKeyParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResponse(req.ID, ErrCodeBadParams, "bad params")
		}
		if err := s.handler.SetEncryptionKey(principal, p.Key); err != nil {
			return errResponse(req.ID, ErrCodeInternal, err.Error())
		}
		return okResponse(req.ID, true)

	case MethodConnectOpenVPN:
		var p OpenVPNConnectParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResponse(req.ID, ErrCodeBadParams, "bad params")
		}
		st, err := s.handler.ConnectOpenVPN(principal, p)
		if err != nil {
			return errResponse(req.ID, ErrCodeTunnelError, err.Error())
		}
		return okResponse(req.ID, st)

	case MethodDisconnectOpenVPN:
		var p TunnelIDParam
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResponse(req.ID, ErrCodeBadParams, "bad params")
		}
		if err := s.handler.DisconnectOpenVPN(principal, p.ID); err != nil {
			return errResponse(req.ID, ErrCodeTunnelError, err.Error())
		}
		return okResponse(req.ID, true)

	case MethodListOpenVPN:
		sessions, err := s.handler.ListOpenVPN(principal)
		if err != nil {
			return errResponse(req.ID, ErrCodeInternal, err.Error())
		}
		return okResponse(req.ID, sessions)

	case MethodUpdateCheck, MethodUpdateInstall, MethodUpdateStatus, MethodUpdateSnooze:
		if s.updater == nil {
			return errResponse(req.ID, ErrCodeInternal, "updates are not available")
		}
		if req.Method == MethodUpdateStatus {
			return okResponse(req.ID, s.updater.UpdateStatus(principal))
		}
		var p UpdateParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResponse(req.ID, ErrCodeBadParams, "bad params")
		}
		if req.Method == MethodUpdateSnooze {
			if err := s.updater.SnoozeUpdate(principal, p.Version); err != nil {
				return errResponse(req.ID, ErrCodeInternal, err.Error())
			}
			return okResponse(req.ID, true)
		}
		if req.Method == MethodUpdateCheck {
			st, err := s.updater.CheckUpdate(principal, p.ServerURL)
			if err != nil {
				return errResponse(req.ID, ErrCodeInternal, err.Error())
			}
			return okResponse(req.ID, st)
		}
		if err := s.updater.InstallUpdate(principal, p.ServerURL); err != nil {
			return errResponse(req.ID, ErrCodeInternal, err.Error())
		}
		return okResponse(req.ID, true)

	default:
		return errResponse(req.ID, -32601, fmt.Sprintf("unknown method %q", req.Method))
	}
}

func eventVisibleToPrincipal(evt Event, principal Principal) bool {
	if !principal.Valid() || (evt.Only != "" && evt.Only != principal.UserID) {
		return false
	}
	switch evt.Type {
	case EventTunnelChanged:
		var info TunnelInfo
		if err := json.Unmarshal(evt.Payload, &info); err != nil {
			return false
		}
		return ownerVisible(info.OwnerID, principal)
	case EventStatsUpdate:
		var info StatsInfo
		if err := json.Unmarshal(evt.Payload, &info); err != nil {
			return false
		}
		return ownerVisible(info.OwnerID, principal)
	case EventOpenVPNChanged:
		var info OpenVPNStatus
		if err := json.Unmarshal(evt.Payload, &info); err != nil {
			return false
		}
		return ownerVisible(info.OwnerID, principal)
	default:
		return true
	}
}

func ownerVisible(ownerID string, principal Principal) bool {
	return ownerID == "" || ownerID == principal.UserID || (ownerID == LegacyOwnerID && !principal.IsLegacy())
}

func okResponse(id int, result interface{}) Response {
	data, _ := json.Marshal(result)
	return Response{Result: data, ID: id}
}

func errResponse(id, code int, msg string) Response {
	msg = strings.TrimSpace(msg)
	return Response{Error: &RPCError{Code: code, Message: msg}, ID: id}
}

func (c *client) respond(resp Response) {
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	c.send(append(data, '\n'))
}
