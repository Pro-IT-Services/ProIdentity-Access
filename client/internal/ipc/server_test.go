package ipc

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

type testHandler struct{ Handler }

func (testHandler) DaemonStatus() (*StatusResult, error) { return &StatusResult{Running: true}, nil }

func newTestServer(t *testing.T) *Server {
	t.Helper()
	s := NewServer(testHandler{}, "")
	t.Cleanup(s.Stop)
	return s
}

// asUser makes every new connection one of userID.
func asUser(t *testing.T, userID string) {
	t.Helper()
	orig := peerPrincipal
	peerPrincipal = func(net.Conn) (Principal, error) { return Principal{UserID: userID, Username: userID}, nil }
	t.Cleanup(func() { peerPrincipal = orig })
}

// connect opens a connection and has one request answered, so that it's
// registered for events.
func connect(t *testing.T, s *Server) (net.Conn, *bufio.Reader) {
	t.Helper()
	theirs, ours := net.Pipe()
	go s.serveConn(ours)
	t.Cleanup(func() { theirs.Close() })
	r := bufio.NewReaderSize(theirs, maxMessage)
	if err := ask(theirs, r); err != nil {
		t.Fatal(err)
	}
	return theirs, r
}

func ask(conn net.Conn, r *bufio.Reader) error {
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if _, err := fmt.Fprintf(conn, `{"method":%q,"id":1}`+"\n", MethodDaemonStatus); err != nil {
		return err
	}
	line, err := r.ReadString('\n')
	if err == nil && !strings.Contains(line, `"running":true`) {
		err = fmt.Errorf("answer: %s", line)
	}
	return err
}

func numbered(n int) Event {
	payload, _ := json.Marshal(UpdateState{State: "downloading", Progress: n})
	return Event{Type: EventUpdateState, Payload: payload}
}

// within fails the test if f doesn't return soon.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s hangs", what)
	}
}

func TestAClientThatDoesNotReadHoldsUpNobody(t *testing.T) {
	s := newTestServer(t)
	connect(t, s) // from here on it reads nothing

	within(t, "sending events", func() {
		for i := 0; i < 100; i++ {
			s.Broadcast(numbered(i))
		}
	})
	var r *bufio.Reader
	within(t, "a new connection", func() { _, r = connect(t, s) })
	within(t, "an event for another client", func() {
		s.Broadcast(numbered(100))
		if line, err := r.ReadString('\n'); err != nil || !strings.Contains(line, `"progress":100`) {
			t.Errorf("got %q %v", line, err)
		}
	})
	within(t, "Stop", s.Stop)
}

func TestASlowClientGetsABurstCompleteAndInOrder(t *testing.T) {
	s := newTestServer(t)
	_, r := connect(t, s)
	const events = 5000
	within(t, "sending events", func() {
		for i := 0; i < events; i++ {
			s.Broadcast(numbered(i))
		}
	})
	for i := 0; i < events; i++ {
		if i%500 == 0 {
			time.Sleep(20 * time.Millisecond)
		}
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("cut off after %d events: %v", i, err)
		}
		var evt Event
		var st UpdateState
		if json.Unmarshal([]byte(line), &evt) != nil || json.Unmarshal(evt.Payload, &st) != nil || st.Progress != i {
			t.Fatalf("event %d: %s", i, line)
		}
	}
}

func TestAClientThatNeverReadsIsDisconnected(t *testing.T) {
	gone := func(s *Server) bool {
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if len(s.ConnectedPrincipals()) == 0 {
				return true
			}
		}
		return false
	}

	// Too much waiting for it.
	s := newTestServer(t)
	connect(t, s)
	payload, _ := json.Marshal(UpdateState{Notes: strings.Repeat("x", 64<<10)})
	for i := 0; i < maxQueued/len(payload)+2; i++ {
		s.Broadcast(Event{Type: EventUpdateState, Payload: payload})
	}
	if !gone(s) {
		t.Error("still connected with a full queue")
	}

	// Little waiting, but for too long.
	orig := writeStall
	writeStall = 50 * time.Millisecond
	s = newTestServer(t)
	connect(t, s)
	s.Broadcast(numbered(1))
	if !gone(s) {
		t.Error("still connected after not reading for too long")
	}
	writeStall = orig
}

func TestConnectionsPerUserAreLimited(t *testing.T) {
	s := newTestServer(t)
	asUser(t, "alice")
	first, _ := connect(t, s)
	for i := 1; i < maxUserConns; i++ {
		connect(t, s)
	}
	refused := func() bool {
		theirs, ours := net.Pipe()
		defer theirs.Close()
		go s.serveConn(ours)
		theirs.SetDeadline(time.Now().Add(5 * time.Second))
		data, _ := io.ReadAll(theirs)
		return string(data) == "DENIED\n"
	}
	if !refused() {
		t.Fatal("one connection too many was accepted")
	}

	asUser(t, "bob")
	connect(t, s) // other users aren't affected

	asUser(t, "alice")
	first.Close()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		s.mu.RLock()
		n := s.conns["alice"]
		s.mu.RUnlock()
		if n < maxUserConns {
			break
		}
		if time.Now().After(end) {
			t.Fatal("a closed connection still counts")
		}
	}
	connect(t, s)
}

func TestRequestBufferStartsSmallAndGrows(t *testing.T) {
	s := newTestServer(t)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	const conns = 8
	for i := 0; i < conns; i++ {
		theirs, ours := net.Pipe()
		defer theirs.Close()
		go s.serveConn(ours)
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		s.mu.RLock()
		n := 0
		for _, c := range s.conns {
			n += c
		}
		s.mu.RUnlock()
		if n == conns {
			break
		}
	}
	time.Sleep(50 * time.Millisecond)
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > conns*100<<10 {
		t.Errorf("%d connections that said nothing took %d KB", conns, used>>10)
	}

	// Long requests still work, up to the same limit as before.
	conn, r := connect(t, s)
	long := `{"method":"none","id":7,"params":"` + strings.Repeat("x", 900<<10) + `"}` + "\n"
	go io.WriteString(conn, long)
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if line, err := r.ReadString('\n'); err != nil || !strings.Contains(line, `"id":7`) {
		t.Fatalf("long request: %q %v", line, err)
	}
}

func TestStartWaitsForItsAddress(t *testing.T) {
	origListen, origFor, origRetry := listen, listenFor, listenRetry
	t.Cleanup(func() { listen, listenFor, listenRetry = origListen, origFor, origRetry })
	listenRetry = 5 * time.Millisecond
	taken := errors.New("in use")
	tries := 0
	free := func() (net.Listener, error) {
		if tries++; tries <= 3 {
			return nil, taken
		}
		return net.Listen("tcp", "127.0.0.1:0")
	}

	listen = free
	s := NewServer(testHandler{}, "")
	if err := s.Start(); err != nil || tries != 4 {
		t.Fatalf("Start() = %v after %d tries", err, tries)
	}
	s.Stop()

	listen = func() (net.Listener, error) { return nil, taken }
	listenFor = 30 * time.Millisecond
	if err := NewServer(testHandler{}, "").Start(); !errors.Is(err, taken) {
		t.Fatalf("Start() on an address that stays taken = %v", err)
	}

	listenFor = time.Hour
	s = NewServer(testHandler{}, "")
	started := make(chan error, 1)
	go func() { started <- s.Start() }()
	time.Sleep(20 * time.Millisecond)
	s.Stop()
	select {
	case err := <-started:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("stopped while waiting: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop doesn't end the wait")
	}
}

// An event for one user goes to nobody else.
func TestEventForOneUser(t *testing.T) {
	evt := numbered(1)
	alice, bob := Principal{UserID: "alice"}, Principal{UserID: "bob"}
	if !eventVisibleToPrincipal(evt, alice) || !eventVisibleToPrincipal(evt, bob) {
		t.Error("an event for everyone is hidden")
	}
	evt.Only = "alice"
	if !eventVisibleToPrincipal(evt, alice) || eventVisibleToPrincipal(evt, bob) {
		t.Error("an event for alice goes to the wrong users")
	}
	if data, _ := json.Marshal(evt); strings.Contains(string(data), "alice") {
		t.Errorf("the user is part of the message: %s", data)
	}
}
