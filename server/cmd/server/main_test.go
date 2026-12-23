package main

import (
	"net/http"
	"testing"
	"time"
)

func TestHTTPServerDropsSlowConnectionsButNotLongDownloads(t *testing.T) {
	s := newHTTPServer("127.0.0.1:0", http.NotFoundHandler())
	if s.ReadHeaderTimeout != 10*time.Second || s.ReadTimeout != 60*time.Second || s.IdleTimeout != 120*time.Second || s.MaxHeaderBytes != 64<<10 {
		t.Errorf("limits: header %v, request %v, idle %v, header size %d", s.ReadHeaderTimeout, s.ReadTimeout, s.IdleTimeout, s.MaxHeaderBytes)
	}
	if s.WriteTimeout != 0 {
		t.Errorf("answers are cut off after %v", s.WriteTimeout)
	}
}
