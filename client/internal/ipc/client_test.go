package ipc

import (
	"net"
	"testing"
	"time"
)

// A service that accepts the connection but never answers must not block the app.
func TestConnectGivesUpOnASilentService(t *testing.T) {
	saved := authTimeout
	authTimeout = 50 * time.Millisecond
	defer func() { authTimeout = saved }()

	c := NewClient()
	c.readToken = func() (string, error) { return "from an older version", nil }
	c.Dial = func() (net.Conn, error) {
		app, service := net.Pipe()
		t.Cleanup(func() { service.Close() })
		go service.Read(make([]byte, 100))
		return app, nil
	}
	done := make(chan error, 1)
	go func() {
		_, err := c.Connect()
		c.Close()
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || c.IsConnected() {
			t.Errorf("connected to a service that never answered (%v)", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for the service")
	}
}
