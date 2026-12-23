package managed

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGetLocalNetwork(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/local-network" {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"servers":[
			{"server_id":"s1","public_ip":true,"subnets":["192.168.100.0/24"],"probe":"192.168.100.1:443"},
			{"server_id":"s2","public_ip":null,"subnets":[],"probe":""}]}`))
	}))
	defer ts.Close()
	r, err := NewClient(ts.URL, "tok").GetLocalNetwork()
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Servers) != 2 {
		t.Fatalf("servers = %+v", r.Servers)
	}
	s1, s2 := r.Servers[0], r.Servers[1]
	if s1.ServerID != "s1" || s1.PublicIP == nil || !*s1.PublicIP || len(s1.Subnets) != 1 || s1.Probe != "192.168.100.1:443" {
		t.Fatalf("s1 = %+v", s1)
	}
	if s2.PublicIP != nil || len(s2.Subnets) != 0 || s2.Probe != "" {
		t.Fatalf("s2 = %+v", s2)
	}
}

func TestGetLocalNetworkOldServer(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"plain 404": func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) },
		"JSON 404": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		},
		"null list": func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"servers":null}`)) },
	} {
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewServer(h)
			defer ts.Close()
			r, err := NewClient(ts.URL, "tok").GetLocalNetwork()
			if err != nil {
				t.Fatal(err)
			}
			if r.Servers == nil || len(r.Servers) != 0 {
				t.Fatalf("servers = %#v", r.Servers)
			}
		})
	}
}

func TestGetLocalNetworkServerDown(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(502)
		_, _ = w.Write([]byte("<html>Bad Gateway</html>"))
	}))
	defer ts.Close()
	if _, err := NewClient(ts.URL, "tok").GetLocalNetwork(); !IsUnavailable(err) {
		t.Fatalf("err = %v", err)
	}
}
