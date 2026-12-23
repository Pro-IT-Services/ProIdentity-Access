package managed

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

const dashboardsJSON = `{
 "dashboards":[{"id":"d1","name":"Company","items":[
   {"id":"i1","kind":"heading","title":"Tools","needs_vpn":false},
   {"id":"i2","kind":"link","title":"Intranet","url":"https://intranet.example.com","icon":"globe","color":"blue","needs_vpn":true,"server_ids":["s1"]},
   {"id":"i3","kind":"launch","title":"Files","url":"\\\\files\\public","image_id":"img1","needs_vpn":false}],
  "sections":[{"type":"bundle","id":"b1","name":"Finance","items":[{"id":"i4","kind":"link","title":"ERP","url":"https://erp","needs_vpn":true,"server_ids":["s1","s2"]}]}]}],
 "images":{"img1":"data:image/png;base64,AAAA"},
 "servers":{"s1":"Office VPN","s2":"DC VPN"},
 "version":"3f2a9c0d1b2e4f56"}`

func checkDashboards(t *testing.T, d *Dashboards) {
	t.Helper()
	if d.Version != "3f2a9c0d1b2e4f56" || len(d.Dashboards) != 1 || d.Servers["s1"] != "Office VPN" || d.Images["img1"] == "" {
		t.Fatalf("reply = %+v", d)
	}
	db := d.Dashboards[0]
	if len(db.Items) != 3 || len(db.Sections) != 1 || db.Sections[0].Type != "bundle" {
		t.Fatalf("dashboard = %+v", db)
	}
	if it, ok := d.FindItem("i4"); !ok || len(it.ServerIDs) != 2 || !it.NeedsVPN {
		t.Fatalf("section item = %+v %v", it, ok)
	}
	if it, _ := d.FindItem("i3"); it.URL != `\\files\public` || it.ImageID != "img1" {
		t.Fatalf("launch item = %+v", it)
	}
	if _, ok := d.FindItem("nope"); ok {
		t.Fatal("found a missing item")
	}
}

func TestGetDashboardsPlain(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/dashboards" {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(dashboardsJSON))
	}))
	defer ts.Close()
	d, err := NewClient(ts.URL, "tok").GetDashboards()
	if err != nil {
		t.Fatal(err)
	}
	checkDashboards(t, d)
}

// A registered device gets the reply encrypted with the device key.
func TestGetDashboardsEncrypted(t *testing.T) {
	clientPriv, clientPub, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	serverPriv, serverPub, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := DeriveAESKey(serverPriv, clientPub)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Device-ID") != "device-1" {
			t.Errorf("X-Device-ID = %q", r.Header.Get("X-Device-ID"))
		}
		body, err := encryptBody(serverKey, []byte(dashboardsJSON), []byte("device-1"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(body)
	}))
	defer ts.Close()
	c, err := NewEncryptedClient(ts.URL, "tok", "device-1", clientPriv, serverPub)
	if err != nil {
		t.Fatal(err)
	}
	d, err := c.GetDashboards()
	if err != nil {
		t.Fatal(err)
	}
	checkDashboards(t, d)
}

func TestGetDashboardsEmptyAndOldServer(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"no dashboards": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"dashboards":null,"images":{},"servers":{},"version":"x"}`))
		},
		"old server (plain 404)": func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		},
		"old server (JSON 404)": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewServer(h)
			defer ts.Close()
			d, err := NewClient(ts.URL, "tok").GetDashboards()
			if err != nil {
				t.Fatal(err)
			}
			if d.Dashboards == nil || len(d.Dashboards) != 0 {
				t.Fatalf("dashboards = %#v", d.Dashboards)
			}
			// The frontend gets [] (not null) so it can test the length.
			b, _ := json.Marshal(d)
			if !json.Valid(b) || string(b[:15]) != `{"dashboards":[` {
				t.Fatalf("json = %s", b)
			}
		})
	}
}

func TestGetDashboardsErrors(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
		check  func(error) bool
	}{
		"setup required": {403, `{"error":"Finish setting up your account first.","code":"setup_required","setup":{"password":true,"two_factor":false}}`, IsSetupRequired},
		"expired":        {401, `{"error":"invalid token"}`, isAuthInvalid},
		"server down":    {502, "<html>Bad Gateway</html>", IsUnavailable},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer ts.Close()
			if _, err := NewClient(ts.URL, "tok").GetDashboards(); !tc.check(err) {
				t.Fatalf("got %T %v", err, err)
			}
		})
	}
}
