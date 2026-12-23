package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"

	"wg-client/internal/ipc"
	"wg-client/internal/managed"
)

// fakeService answers like the service. It lists the saved tunnel only once it
// has the encryption key, and has forgotten the key after a restart.
type fakeService struct {
	mu     sync.Mutex
	conn   net.Conn
	down   bool
	hasKey bool
	keys   int // how often the key was sent
}

func (s *fakeService) dial() (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down {
		return nil, errors.New("the service isn't running")
	}
	theirs, ours := net.Pipe()
	s.conn = ours
	go s.serve(ours)
	return theirs, nil
}

func (s *fakeService) serve(conn net.Conn) {
	for r := bufio.NewScanner(conn); r.Scan(); {
		// With the token of an old service that's installed on this computer.
		if strings.HasPrefix(r.Text(), "AUTH ") {
			_, _ = conn.Write([]byte("OK\n"))
			continue
		}
		var req ipc.Request
		if json.Unmarshal(r.Bytes(), &req) != nil {
			return
		}
		tunnels := []ipc.TunnelInfo{}
		s.mu.Lock()
		if req.Method == ipc.MethodSetEncryptionKey {
			s.hasKey = true
			s.keys++
		}
		if s.hasKey {
			tunnels = append(tunnels, ipc.TunnelInfo{ID: "saved", Name: "Home", Status: ipc.StatusDisconnected})
		}
		s.mu.Unlock()
		resp := ipc.Response{ID: req.ID}
		if req.Method == ipc.MethodListTunnels {
			resp.Result, _ = json.Marshal(tunnels)
		}
		if json.NewEncoder(conn).Encode(resp) != nil {
			return
		}
	}
}

func (s *fakeService) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down, s.hasKey = true, false
	_ = s.conn.Close()
}

func (s *fakeService) start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down = false
}

func (s *fakeService) sent() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keys
}

// The service is restarted by the system when it crashes. The saved tunnels
// must come back with the next refresh, not only when the app is restarted.
func TestSavedTunnelsAreBackAfterServiceRestart(t *testing.T) {
	useTempUserConfig(t)
	t.Setenv("ProgramData", t.TempDir()) // no token of a service on this computer
	svc := &fakeService{}
	a := &App{client: ipc.NewClient(), mSettings: &managed.Settings{}}
	a.client.Dial = svc.dial
	defer a.client.Close()

	refresh := func(when string) {
		t.Helper()
		for range 3 {
			tunnels, err := a.ListTunnels()
			if err != nil {
				t.Fatalf("%s: %v", when, err)
			}
			if len(tunnels) != 1 || tunnels[0].ID != "saved" {
				t.Fatalf("%s: the saved tunnel is missing: %+v", when, tunnels)
			}
		}
	}

	a.tryConnect()
	eventually(t, "the key is sent at start", func() bool { return svc.sent() > 0 })
	refresh("at start")
	if n := svc.sent(); n != 1 {
		t.Fatalf("the key was sent %d times over one connection", n)
	}

	svc.stop()
	eventually(t, "the app notices", func() bool { return !a.client.IsConnected() })
	if _, err := a.ListTunnels(); err == nil {
		t.Fatal("no error although the service isn't running")
	}
	svc.start()
	refresh("after the restart")
	if n := svc.sent(); n != 2 {
		t.Fatalf("the key was sent %d times over two connections", n)
	}
}
