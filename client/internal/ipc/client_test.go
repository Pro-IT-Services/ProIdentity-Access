package ipc

import (
	"errors"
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

type exportHandler struct{ testHandler }

func (exportHandler) ExportTunnel(p Principal, id string) (*ImportParams, error) {
	if p.UserID != "user-a" || id != "t1" {
		return nil, errors.New("not found")
	}
	return &ImportParams{Name: "corp", ConfigContent: "[Interface]"}, nil
}

func TestExportTunnelIsAskedAsTheUser(t *testing.T) {
	asUser(t, "user-a")
	s := NewServer(exportHandler{}, "")
	t.Cleanup(s.Stop)
	c := NewClient()
	c.readToken = func() (string, error) { return "", nil }
	c.Dial = func() (net.Conn, error) {
		app, service := net.Pipe()
		go s.serveConn(service)
		return app, nil
	}
	if _, err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got, err := c.ExportTunnel("t1"); err != nil || got.Name != "corp" || got.ConfigContent != "[Interface]" {
		t.Errorf("ExportTunnel() = %+v, %v", got, err)
	}
	if got, err := c.ExportTunnel("other"); err == nil {
		t.Errorf("ExportTunnel() of an unknown tunnel = %+v", got)
	}
}
