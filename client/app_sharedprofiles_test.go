package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"wg-client/internal/config"
	wgcrypto "wg-client/internal/crypto"
	"wg-client/internal/dashboard"
	"wg-client/internal/ipc"
	"wg-client/internal/localnet"
	"wg-client/internal/managed"
)

const (
	testProfileKey = "cHJpdmF0ZS1rZXktb2YtdGhlLXRlc3QtcHJvZmlsZSE="
	testProfile    = "[Interface]\nPrivateKey = " + testProfileKey + "\nAddress = 10.0.0.2/32\n" +
		"\n[Peer]\nPublicKey = cHVibGljLWtleS1vZi10aGUtdGVzdC1wcm9maWxlISE=\nEndpoint = home.example.com:51820\nAllowedIPs = 10.0.0.0/24\n"

	// testProfile with the key 0, 1, ... 31, made by Node's crypto: in the common
	// format, and as Android up to 0.7.33 stored it.
	profileVector    = "AAECAwQFBgcICQoLHEu4b6CXpHruJMqB4ZsRG+Ki4n+VAn9BGAStz20NbfQxSv3N3ZtK8wDGTbT8429QghU43za1kItL9GJTbrmYgoNmlT/u22cFeCbPHZyvM8gJuudSWFN9WtLOrMZyq+norooE7PQ0qnb3f3XXMVUcX9kvNMKBgknwAagjoee1X3jhOzH21ZCeJ2ymHttZmX21VZnaWFRG6ybFDK1K8JeHiuP493ud3/Fezwywn/Hl/trwvqZHpcgc0V/q8f9D9b2yfyDljWi5n5lEdu7Gi3H3tM9O1kYSMo77ELzYzTzmV7XUdWf2c8EhRA=="
	oldAndroidVector = "eyJjdCI6IkFBRUNBd1FGQmdjSUNRb0xIRXU0YjZDWHBIcnVKTXFCNFpzUkcrS2k0bitWQW45QkdBU3R6MjBOYmZReFN2M04zWnRLOHdER1RiVDg0MjlRZ2hVNDN6YTFrSXRMOUdKVGJybVlnb05tbFQvdTIyY0ZlQ2JQSFp5dk04Z0p1dWRTV0ZOOVd0TE9yTVp5cStub3Jvb0U3UFEwcW5iM2YzWFhNVlVjWDlrdk5NS0Jna253QWFnam9lZTFYM2poT3pIMjFaQ2VKMnltSHR0Wm1YMjFWWm5hV0ZSRzZ5YkZESzFLOEplSGl1UDQ5M3VkMy9GZXp3eXduL0hsL3Ryd3ZxWkhwY2djMFYvcThmOUQ5YjJ5ZnlEbGpXaTVuNWxFZHU3R2kzSDN0TTlPMWtZU01vNzdHSTh4RVhxV2FRdEkzbnYxVnovbHlRPT0ifQ=="
)

func vectorKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}

func unbase64(t *testing.T, s string) []byte {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// profileService stands in for the service: tunnels with their text.
type profileService struct {
	mu        sync.Mutex
	tunnels   map[string]ipc.TunnelInfo
	text      map[string]string
	n         int
	onImport  func()        // before a one-time import is answered
	onConnect *ipc.RPCError // answer to a connect
	onSave    *ipc.RPCError // answer to an import that is to be saved
	onDelete  *ipc.RPCError // answer to deleting a tunnel
	slowDown  time.Duration // how long disconnecting takes
	silent    bool          // no server answers a tunnel
	openVPN   []string      // IDs of the OpenVPN connections
	onOpenVPN func()        // before an OpenVPN connect is answered
	update    string        // state of an update
}

func (s *profileService) dial() (net.Conn, error) {
	theirs, ours := net.Pipe()
	go func() {
		defer ours.Close()
		for r := bufio.NewScanner(ours); r.Scan(); {
			if strings.HasPrefix(r.Text(), "AUTH ") {
				_, _ = ours.Write([]byte("OK\n"))
				continue
			}
			var req ipc.Request
			if json.Unmarshal(r.Bytes(), &req) != nil {
				return
			}
			result, rpcErr := s.answer(req)
			resp := ipc.Response{ID: req.ID, Error: rpcErr}
			resp.Result, _ = json.Marshal(result)
			if json.NewEncoder(ours).Encode(resp) != nil {
				return
			}
		}
	}()
	return theirs, nil
}

func (s *profileService) answer(req ipc.Request) (any, *ipc.RPCError) {
	if req.Method == ipc.MethodImportEphemeral && s.onImport != nil {
		s.onImport()
	}
	if req.Method == ipc.MethodConnectOpenVPN && s.onOpenVPN != nil {
		s.onOpenVPN()
	}
	if req.Method == ipc.MethodDisconnect {
		time.Sleep(s.slowDown)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var p struct {
		ID, Name      string
		ConfigContent string `json:"config_content"`
	}
	_ = json.Unmarshal(req.Params, &p)
	info, known := s.tunnels[p.ID]
	switch req.Method {
	case ipc.MethodListTunnels:
		list := []ipc.TunnelInfo{}
		for _, t := range s.tunnels {
			list = append(list, t)
		}
		return list, nil
	case ipc.MethodImportTunnel, ipc.MethodImportEphemeral:
		if req.Method == ipc.MethodImportTunnel && s.onSave != nil {
			return nil, s.onSave
		}
		if _, err := config.ParseString(p.ConfigContent); err != nil {
			return nil, &ipc.RPCError{Message: err.Error()}
		}
		s.n++
		t := ipc.TunnelInfo{ID: "t" + strconv.Itoa(s.n), Name: p.Name, Status: ipc.StatusDisconnected, Ephemeral: req.Method == ipc.MethodImportEphemeral}
		s.tunnels[t.ID], s.text[t.ID] = t, p.ConfigContent
		return t, nil
	case ipc.MethodExportTunnel:
		if !known {
			return nil, &ipc.RPCError{Message: "not found"}
		}
		return ipc.ImportParams{Name: info.Name, ConfigContent: s.text[p.ID]}, nil
	case ipc.MethodGetStats:
		if s.silent {
			return ipc.StatsInfo{TunnelID: p.ID}, nil
		}
		return ipc.StatsInfo{TunnelID: p.ID, LastHandshake: 1}, nil
	case ipc.MethodUpdateStatus:
		return ipc.UpdateState{State: s.update}, nil
	case ipc.MethodListOpenVPN:
		list := []ipc.OpenVPNStatus{}
		for _, id := range s.openVPN {
			list = append(list, ipc.OpenVPNStatus{ID: id, Status: ipc.StatusConnected})
		}
		return list, nil
	case ipc.MethodConnectOpenVPN:
		if !slices.Contains(s.openVPN, p.ID) {
			s.openVPN = append(s.openVPN, p.ID)
		}
		return ipc.OpenVPNStatus{ID: p.ID, Name: p.Name, Status: ipc.StatusConnecting}, nil
	case ipc.MethodDisconnectOpenVPN:
		s.openVPN = slices.DeleteFunc(s.openVPN, func(id string) bool { return id == p.ID })
	case ipc.MethodDeleteTunnel:
		if s.onDelete != nil {
			return nil, s.onDelete
		}
		delete(s.tunnels, p.ID)
	case ipc.MethodConnectTunnel, ipc.MethodDisconnect:
		if req.Method == ipc.MethodConnectTunnel && s.onConnect != nil {
			return nil, s.onConnect
		}
		if known {
			info.Status = ipc.StatusConnected
			if req.Method == ipc.MethodDisconnect {
				info.Status = ipc.StatusDisconnected
			}
			s.tunnels[p.ID] = info
		}
	}
	return nil, nil
}

// add puts a tunnel into the service.
func (s *profileService) add(id string, status ipc.TunnelStatus, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tunnels[id], s.text[id] = ipc.TunnelInfo{ID: id, Name: "Home", Status: status}, text
}

func (s *profileService) has(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.tunnels[id]
	return ok
}

// openVPNs returns the IDs of the OpenVPN connections.
func (s *profileService) openVPNs() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.openVPN, " ")
}

func (s *profileService) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tunnels)
}

// profileServer stands in for the server.
type profileServer struct {
	mu       sync.Mutex
	key      []byte
	names    map[string]string
	content  map[string][]byte
	calls    []string
	importOK bool
	refuse   func(call string) (status int, message string) // 0: go on
	before   func(call string)                              // runs before a call is answered
	altered  bool                                           // stored profiles come back changed
	lost     bool                                           // the answers to uploads get lost
	late     func()                                         // stores the last lost upload, if it isn't yet
	out      bool                                           // the person signed out
}

func (s *profileServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1")
	call := r.Method + " " + path
	if s.before != nil {
		s.before(call)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, call)
	answer := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if s.refuse != nil {
		if status, message := s.refuse(call); status != 0 {
			answer(status, map[string]string{"error": message})
			return
		}
	}
	if s.out && call != "GET /info" && call != "POST /auth/login" {
		answer(401, map[string]string{"error": "invalid token"})
		return
	}
	id := strings.TrimPrefix(path, "/user/configs/")
	switch {
	case call == "POST /auth/logout":
		s.out = true
		answer(200, map[string]bool{"ok": true})
	case call == "GET /info":
		answer(200, map[string]any{"vpn_name": "Example", "allow_personal_import": s.importOK})
	case call == "POST /register":
		answer(200, map[string]string{"device_id": "d2"})
	case call == "POST /auth/login":
		var body struct{ Username string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		answer(200, map[string]string{"token": "new", "username": body.Username})
	case call == "POST /sessions":
		answer(200, map[string]string{"session_id": "s1", "wg_config": testProfile})
	case strings.HasPrefix(call, "GET /openvpn/profiles/"):
		answer(200, map[string]string{"name": "Branch", "config": "dev tun"})
	case strings.HasSuffix(call, "/claim"):
		answer(200, map[string]string{"name": "Lab", "config": testProfile})
	case strings.HasPrefix(call, "DELETE /sessions/"), strings.HasSuffix(call, "/release"):
		answer(200, map[string]bool{"ok": true})
	case call == "GET /user/config-key":
		answer(200, map[string]any{"key": s.key})
	case call == "GET /user/configs":
		list := []managed.UserConfigInfo{}
		for id, name := range s.names {
			list = append(list, managed.UserConfigInfo{ID: id, Name: name})
		}
		answer(200, list)
	case call == "POST /user/configs":
		var body struct {
			Name    string
			Content []byte `json:"encrypted_content"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if name := strings.TrimSpace(body.Name); name == "" || len(name) > 128 {
			answer(400, map[string]string{"error": "name must be 1-128 characters"})
			return
		}
		id := "p" + strconv.Itoa(len(s.calls))
		store := func() { s.names[id], s.content[id] = strings.TrimSpace(body.Name), body.Content }
		if s.lost {
			if s.late = store; s.importOK {
				store()
			}
			panic(http.ErrAbortHandler)
		}
		store()
		answer(200, map[string]string{"id": id})
	case s.names[id] == "":
		answer(404, map[string]string{"error": "config not found"})
	case r.Method == "DELETE":
		delete(s.names, id)
		answer(200, map[string]bool{"ok": true})
	default:
		data := s.content[id]
		if s.altered {
			data, _ = wgcrypto.EncryptAES256GCM(s.key, []byte(testProfile+"MTU = 1280\n"))
		}
		answer(200, map[string]any{"id": id, "name": s.names[id], "encrypted_content": data})
	}
}

// add stores a profile on the server, as another device does.
func (s *profileServer) add(id, name string, content []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.names[id], s.content[id] = name, content
}

func (s *profileServer) remove(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.names, id)
}

// replaceKeyAfter makes a new key right after the next call that starts like this, as
// servers up to 0.7.37 can.
func (s *profileServer) replaceKeyAfter(call string) {
	var once sync.Once
	next := false
	s.before = func(c string) {
		if next {
			once.Do(func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				s.key = bytes.Repeat([]byte{7}, 32)
			})
		}
		next = next || strings.HasPrefix(c, call)
	}
}

// fail refuses the calls that start like this.
func (s *profileServer) fail(start ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuse = func(call string) (int, string) {
		for _, c := range start {
			if strings.HasPrefix(call, c) {
				return 503, "The server is being updated. Try again in a minute."
			}
		}
		return 0, ""
	}
}

// failAfter refuses the calls that start like this once another one was made.
func (s *profileServer) failAfter(first, start string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuse = func(call string) (int, string) {
		if strings.HasPrefix(call, start) && slices.ContainsFunc(s.calls, func(c string) bool { return strings.HasPrefix(c, first) }) {
			return 503, "The server is being updated. Try again in a minute."
		}
		return 0, ""
	}
}

func (s *profileServer) stored() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.names)
}

func (s *profileServer) called(call string) (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.calls {
		if strings.HasPrefix(c, call) {
			n++
		}
	}
	return n
}

// lockedBuffer is a log other goroutines may still write to.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// profileApp is signed in as anna. No test may log the key of a profile.
func profileApp(t *testing.T) (*App, *profileService, *profileServer) {
	t.Helper()
	useTempUserConfig(t)
	t.Setenv("ProgramData", t.TempDir()) // no token of a service on this computer
	logged := &lockedBuffer{}
	log.SetOutput(logged)
	svc := &profileService{tunnels: map[string]ipc.TunnelInfo{}, text: map[string]string{}}
	srv := &profileServer{key: vectorKey(), names: map[string]string{}, content: map[string][]byte{}, importOK: true}
	ts := httptest.NewServer(srv)
	a := &App{
		client:             ipc.NewClient(),
		mSettings:          &managed.Settings{ServerURL: ts.URL, Token: "tok", Username: "anna"},
		mClient:            managed.NewClient(ts.URL, "tok"),
		mUserConfigs:       map[string]string{},
		mUserConfigTunnels: map[string]string{},
		mConnecting:        map[string]bool{},
		mStoring:           map[string]bool{},
		mSessions:          map[string]*activeSession{},
		mWGP:               map[string]*wgpSession{},
		mSent:              map[string][]*sentProfile{},
		mStarted:           map[string]*managed.Client{},
		mAllowImport:       true,
		pollKick:           make(chan struct{}, 1),
		localNetKick:       make(chan struct{}, 1),
		localNet:           &localnet.Checker{},
		dashStore:          dashboard.NewStore(t.TempDir()),
	}
	a.client.Dial = svc.dial
	a.tun = newTunnelAccess(a.client)
	t.Cleanup(func() {
		a.client.Close()
		ts.Close()
		log.SetOutput(os.Stderr)
		if out := logged.String(); strings.Contains(out, testProfileKey) || strings.Contains(out, "PrivateKey") {
			t.Errorf("the log contains the profile:\n%s", out)
		}
	})
	return a, svc, srv
}

// shared puts a profile on the server and on the list, and returns its ID.
func shared(t *testing.T, a *App, srv *profileServer, id string) string {
	t.Helper()
	srv.add(id, "Office", unbase64(t, profileVector))
	if err := a.syncServerConfigs(a.mClient); err != nil {
		t.Fatal(err)
	}
	return uconfPrefix + id
}

func importForAll(a *App) func(name, text string) (*ipc.TunnelInfo, error) {
	return func(name, text string) (*ipc.TunnelInfo, error) { return a.ImportSharedTunnel("page", name, text) }
}

// shown returns the status of the tunnels the window lists, by ID.
func shown(t *testing.T, a *App) map[string]ipc.TunnelStatus {
	t.Helper()
	tunnels, err := a.ListTunnels()
	if err != nil {
		t.Fatal(err)
	}
	list := map[string]ipc.TunnelStatus{}
	for _, tunnel := range tunnels {
		list[tunnel.ID] = tunnel.Status
	}
	return list
}

func TestOldAndroidFormat(t *testing.T) {
	for text, want := range map[string]bool{
		`{"ct": "AAEC"}`:                   true,
		` {"ct":""} `:                      true,
		`{"ct": 1}`:                        false,
		`{"ct": "AAEC", "v": 2}`:           false,
		`{"CT": "AAEC"}`:                   false,
		`{}`:                               false,
		`["ct"]`:                           false,
		`{"ct": "AAEC"} and more`:          false,
		"{\x00 random bytes, an old nonce": false,
	} {
		if got := oldAndroidFormat([]byte(text)); got != want {
			t.Errorf("oldAndroidFormat(%q) = %v", text, got)
		}
	}
}

// What another app stored opens here.
func TestOpenProfile(t *testing.T) {
	plain, err := openProfile(vectorKey(), unbase64(t, profileVector))
	if err != nil || string(plain) != testProfile {
		t.Errorf("openProfile() = %q, %v", plain, err)
	}
	if _, err := openProfile(vectorKey(), unbase64(t, oldAndroidVector)); err == nil || err.Error() != tr("err.profileOldAndroid") {
		t.Errorf("stored by an old Android app: %v", err)
	}
	for _, data := range [][]byte{nil, []byte("short"), unbase64(t, profileVector)[1:]} {
		if _, err := openProfile(vectorKey(), data); err == nil || err.Error() != tr("err.profileUnreadable") {
			t.Errorf("openProfile(%d bytes): %v", len(data), err)
		}
	}
}

func TestImportForAllDevices(t *testing.T) {
	a, svc, srv := profileApp(t)
	info, err := a.ImportSharedTunnel("page", "Office", testProfile)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimPrefix(info.ID, uconfPrefix)
	plain, err := openProfile(srv.key, srv.content[id])
	if err != nil || string(plain) != testProfile || srv.names[id] != "Office" {
		t.Errorf("the server has %q, %v", plain, err)
	}
	if svc.count() != 0 {
		t.Error("a shared profile was given to the service, which writes it to disk")
	}
	if _, ok := shown(t, a)[info.ID]; !ok {
		t.Error("not on the list")
	}
	// The server needs a name, the service makes one up.
	if info, err := a.ImportSharedTunnel("page", "", testProfile); err != nil || !strings.HasPrefix(info.Name, "tunnel-") {
		t.Errorf("without a name: %+v, %v", info, err)
	}
	// The Android app opens nothing with lines it doesn't know.
	info, err = a.ImportSharedTunnel("page", "Linux", strings.Replace(testProfile, "\n[Peer]", "PostUp = x\nTable = off\n; note\n[Peer]", 1))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := openProfile(srv.key, srv.content[strings.TrimPrefix(info.ID, uconfPrefix)]); err != nil || string(plain) != testProfile {
		t.Errorf("with lines for Linux: the server has %q, %v", plain, err)
	}
}

// Every import is checked before it is stored anywhere, and what is wrong is said
// without the key. A profile an older version of the app stored without the check
// isn't shared, and still connects here.
func TestIncompleteProfiles(t *testing.T) {
	noKey := strings.Replace(testProfile, "PrivateKey = ", "PrivateKey ", 1)
	noNetworks := strings.Replace(testProfile, "AllowedIPs = 10.0.0.0/24\n", "", 1)
	a, svc, srv := profileApp(t)
	noEquals := strings.Replace(testProfile, "Address = ", "Address ", 1)
	line := "(" + strings.ReplaceAll(tr("err.profileLine"), "{n}", "3") + ")"
	for text, place := range map[string]string{noKey: "([Interface] PrivateKey)", noEquals: line, noNetworks: "([Peer] AllowedIPs)"} {
		for name, imported := range map[string]func(string, string) (*ipc.TunnelInfo, error){"all": importForAll(a), "here": a.ImportTunnel} {
			_, err := imported("Office", text)
			if err == nil || err.Error() != "parse config: "+tr("err.profileIncomplete")+" "+place {
				t.Errorf("%s: %v, want %s", name, err, place)
			}
		}
	}
	svc.add("home", ipc.StatusDisconnected, noNetworks)
	if _, err := a.ShareTunnel("page", "home"); err == nil || err.Error() != tr("err.profileNotShareable")+" ([Peer] AllowedIPs)" {
		t.Errorf("shared: %v", err)
	}
	if srv.called("POST") != 0 || svc.count() != 1 {
		t.Errorf("%d uploads, %d tunnels here", srv.called("POST"), svc.count())
	}
	if err := a.ConnectTunnel("home"); err != nil || shown(t, a)["home"] != ipc.StatusConnected {
		t.Errorf("it no longer connects here: %v", err)
	}
}

// The person may delete the file after this, so it must open on the other devices.
func TestImportForAllDevicesIsChecked(t *testing.T) {
	a, svc, srv := profileApp(t)
	a.mConfigKey = make([]byte, 32) // out of date
	if _, err := a.ImportSharedTunnel("page", "Office", testProfile); err != nil {
		t.Errorf("with an old key kept here: %v", err)
	}
	for name, prepare := range map[string]func(){
		"another key":  func() { srv.replaceKeyAfter("POST") },
		"changed text": func() { srv.altered = true },
	} {
		prepare()
		info, err := a.ImportSharedTunnel("page", "Home", testProfile)
		if err == nil || err.Error() != tr("err.profileNotStored") {
			t.Errorf("%s: %+v, %v", name, info, err)
		}
		srv.altered = false
		if srv.stored() != 1 || svc.count() != 0 || len(a.mUserConfigs) != 1 {
			t.Errorf("%s: %d on the server, %d here, list %v", name, srv.stored(), svc.count(), a.mUserConfigs)
		}
	}
	if _, err := a.ImportSharedTunnel("page", "Home", testProfile); err != nil {
		t.Errorf("trying again: %v", err)
	}
}

// The person must not read that it failed and find it on the server. A copy that
// couldn't be checked stays, because another device may use it already, and the next
// try takes it.
func TestUploadThatCannotBeChecked(t *testing.T) {
	const busy = "The server is being updated. Try again in a minute."
	for name, put := range map[string]func(*App) (*ipc.TunnelInfo, error){
		"import": func(a *App) (*ipc.TunnelInfo, error) { return a.ImportSharedTunnel("page", "Home ", testProfile) },
		"share":  func(a *App) (*ipc.TunnelInfo, error) { return a.ShareTunnel("page", "home") },
	} {
		start := func(t *testing.T) (*App, *profileService, *profileServer) {
			a, svc, srv := profileApp(t)
			if name == "share" {
				svc.add("home", ipc.StatusDisconnected, testProfile)
			}
			// Another text under this name, of another device, and not on the list yet.
			other, _ := wgcrypto.EncryptAES256GCM(srv.key, []byte(testProfile+"PersistentKeepalive = 25\n"))
			srv.add("other", "Home", other)
			return a, svc, srv
		}
		failed := func(t *testing.T, a *App, svc *profileService, srv *profileServer, want string, copies int) {
			t.Helper()
			if _, err := put(a); err == nil || err.Error() != want {
				t.Errorf("error %v, want %s", err, want)
			}
			if srv.names["other"] == "" || srv.stored() != 1+copies {
				t.Errorf("on the server: %v", srv.names)
			}
			if svc.has("home") != (name == "share") {
				t.Error("the profile on this device isn't as it was")
			}
		}
		works := func(t *testing.T, a *App, svc *profileService, srv *profileServer) {
			t.Helper()
			info, err := put(a)
			if err != nil {
				t.Fatal(err)
			}
			if srv.called("POST") != 1 || srv.stored() != 2 || srv.called("DELETE") != 0 || info.ID == "uconf:other" {
				t.Errorf("shared as %s, the server has %v after %v", info.ID, srv.names, srv.calls)
			}
			if a.mUserConfigs[info.ID] == "" || svc.count() != 0 || len(a.mSent) != 0 {
				t.Errorf("%d here, list %v, %d copies in memory", svc.count(), a.mUserConfigs, len(a.mSent))
			}
		}
		t.Run(name+": no answer, and it is there", func(t *testing.T) {
			a, svc, srv := start(t)
			srv.lost = true
			works(t, a, svc, srv)
		})
		t.Run(name+": no answer, and it doesn't open", func(t *testing.T) {
			a, svc, srv := start(t)
			srv.lost = true
			srv.replaceKeyAfter("POST")
			if _, err := put(a); err == nil || strings.Contains(err.Error(), tr("err.profileCopyMayStay")) {
				t.Errorf("error %v", err)
			}
			if srv.names["other"] == "" || srv.stored() != 1 || svc.has("home") != (name == "share") {
				t.Errorf("on the server: %v, %d here", srv.names, svc.count())
			}
		})
		t.Run(name+": no answer, and it arrives later", func(t *testing.T) {
			a, svc, srv := start(t)
			srv.lost, srv.importOK = true, false
			if _, err := put(a); err == nil || strings.Contains(err.Error(), tr("err.profileCopyMayStay")) {
				t.Errorf("the list says that it isn't there: %v", err)
			}
			srv.late()
			works(t, a, svc, srv)
		})
		for _, call := range []string{"GET /user/configs", "GET /user/configs/", "GET /user/config-key"} {
			t.Run(name+": the server can't be asked: "+call, func(t *testing.T) {
				a, svc, srv := start(t)
				srv.failAfter("POST", call)
				failed(t, a, svc, srv, busy+" "+tr("err.profileCopyMayStay"), 1)
				failed(t, a, svc, srv, busy+" "+tr("err.profileCopyMayStay"), 1) // still, before anything is sent
				if srv.called("DELETE") != 0 {
					t.Error("deleted although another device may use it")
				}
				srv.refuse = nil
				works(t, a, svc, srv)
			})
		}
	}
}

// The phones write a profile in another order. It is the same one, so no second one is
// stored.
func TestCopyFromAnotherAppIsUsed(t *testing.T) {
	fromPhone := "[Interface]\nAddress = 10.0.0.2/32\nPrivateKey = " + testProfileKey + "\nMTU = 1420\n" +
		"[Peer]\nPublicKey = cHVibGljLWtleS1vZi10aGUtdGVzdC1wcm9maWxlISE=\nAllowedIPs = 10.0.0.0/24\nEndpoint = home.example.com:51820"
	for name, put := range map[string]func(*App) (*ipc.TunnelInfo, error){
		"import": func(a *App) (*ipc.TunnelInfo, error) { return a.ImportSharedTunnel("page", "Home", fromPhone) },
		"share":  func(a *App) (*ipc.TunnelInfo, error) { return a.ShareTunnel("page", "home") },
	} {
		for _, c := range []struct {
			there string
			same  bool
		}{
			{fromPhone, true},
			{strings.Replace(fromPhone, "10.0.0.2/32", "10.0.0.3/32", 1), false},
			{fromPhone + "\nPersistentKeepalive = on", false}, // not every app opens it
		} {
			t.Run(fmt.Sprintf("%s, the same: %v", name, c.same), func(t *testing.T) {
				a, svc, srv := profileApp(t)
				svc.add("home", ipc.StatusDisconnected, testProfile)
				sealed, _ := wgcrypto.EncryptAES256GCM(srv.key, []byte(c.there))
				srv.add("phone", "Home", sealed)
				info, err := put(a)
				if err != nil {
					t.Fatal(err)
				}
				if (info.ID == "uconf:phone") != c.same || (srv.stored() == 1) != c.same || srv.names["phone"] == "" {
					t.Errorf("used %s, on the server: %v", info.ID, srv.names)
				}
			})
		}
	}
}

// The person corrects the text or the name on the import page and tries again. The copy
// sent before opens, so another device may rely on it: it stays, and the person reads
// that it may be there.
func TestTryingAgainWithAnotherText(t *testing.T) {
	const list, key, upload = "GET /user/configs/", "GET /user/config-key", "POST /user/configs"
	corrected := strings.Replace(testProfile, "10.0.0.2/32", "10.0.0.3/32", 1)
	start := func(t *testing.T) (*App, *profileServer) {
		a, _, srv := profileApp(t)
		srv.failAfter("POST", list)
		if _, err := a.ImportSharedTunnel("page", "Home", testProfile); err == nil || srv.stored() != 1 {
			t.Fatalf("%v, on the server: %v", err, srv.names)
		}
		srv.refuse = nil
		return a, srv
	}
	for _, c := range []struct {
		name, refused string
		status        int
	}{{"Home", upload, 503}, {"Home", upload, 409}, {"Office", key, 503}, {"Office", upload, 503}, {"Office", upload, 409}} {
		t.Run(fmt.Sprintf("as %s, %s answers %d", c.name, c.refused, c.status), func(t *testing.T) {
			a, srv := start(t)
			first := maps.Clone(srv.names)
			srv.refuse = func(call string) (int, string) {
				if call == c.refused {
					return c.status, "Not now."
				}
				return 0, ""
			}
			if _, err := a.ImportSharedTunnel("page", c.name, corrected); err == nil || err.Error() != "Not now. "+tr("err.profileCopyMayStay") {
				t.Errorf("error %v", err)
			}
			if !maps.Equal(srv.names, first) || srv.called("DELETE") != 0 {
				t.Errorf("on the server: %v", srv.names)
			}
			srv.refuse = nil
			if _, err := a.ImportSharedTunnel("page", c.name, corrected); err != nil || srv.stored() != 2 || srv.called("DELETE") != 0 {
				t.Errorf("%v, on the server: %v", err, srv.names)
			}
		})
	}
	t.Run("as Office, and the first upload got no answer", func(t *testing.T) {
		a, _, srv := profileApp(t)
		srv.lost = true
		srv.failAfter("POST", "GET /user/configs")
		if _, err := a.ImportSharedTunnel("page", "Home", testProfile); err == nil || srv.stored() != 1 {
			t.Fatalf("%v, on the server: %v", err, srv.names)
		}
		srv.refuse = func(call string) (int, string) {
			if call == upload {
				return 409, "Not now."
			}
			return 0, ""
		}
		if _, err := a.ImportSharedTunnel("page", "Office", corrected); err == nil || err.Error() != "Not now. "+tr("err.profileCopyMayStay") {
			t.Errorf("error %v", err)
		}
		srv.remove(slices.Collect(maps.Keys(srv.names))[0])
		srv.add("other", "Lab", unbase64(t, profileVector)) // another device's
		if _, err := a.ImportSharedTunnel("page", "Office", corrected); err == nil || err.Error() != "Not now." {
			t.Errorf("the list says that there is none: %v", err)
		}
	})
	for want, prepare := range map[string]func(*App, *profileServer){
		"err.profileNotStored": func(_ *App, srv *profileServer) { srv.altered = true },
		"err.sessionExpired": func(a *App, srv *profileServer) {
			srv.before = func(call string) {
				if call == key {
					a.softLogout(a.mClient)
				}
			}
		},
	} {
		t.Run(want, func(t *testing.T) {
			a, srv := start(t)
			prepare(a, srv)
			if _, err := a.ImportSharedTunnel("page", "Office", corrected); err == nil || err.Error() != tr(want)+" "+tr("err.profileCopyMayStay") {
				t.Errorf("error %v", err)
			}
			if srv.stored() != 1 {
				t.Errorf("on the server: %v", srv.names)
			}
		})
	}
	t.Run("the first one doesn't open any more", func(t *testing.T) {
		a, srv := start(t)
		srv.key = bytes.Repeat([]byte{7}, 32)
		if _, err := a.ImportSharedTunnel("page", "Home", corrected); err != nil || srv.stored() != 1 || srv.called("DELETE") != 1 {
			t.Errorf("%v, on the server: %v", err, srv.names)
		}
	})
}

// The server needs a name, so the app makes one up. Trying again has to find the copy
// that is there under it.
func TestTryingAgainWithoutAName(t *testing.T) {
	a, _, srv := profileApp(t)
	srv.failAfter("POST", "GET /user/configs/")
	if _, err := a.ImportSharedTunnel("page", "", testProfile); err == nil || srv.stored() != 1 {
		t.Fatalf("%v, on the server: %v", err, srv.names)
	}
	srv.refuse = nil
	first, err := a.ImportSharedTunnel("page", " ", testProfile)
	if err != nil || srv.stored() != 1 {
		t.Fatalf("%v, on the server: %v", err, srv.names)
	}
	next, err := a.ImportSharedTunnel("next page", "", testProfile)
	if err != nil || next.Name == first.Name {
		t.Errorf("%v, two imports are called %s", err, first.Name)
	}
}

// The server refuses longer names, in English. The other apps shorten them the same way.
func TestLongNamesAreShortened(t *testing.T) {
	for name, want := range map[string]string{
		"  Home ":                              "Home",
		strings.Repeat("a", 128):               strings.Repeat("a", 128),
		strings.Repeat("a", 200):               strings.Repeat("a", 128),
		strings.Repeat("á", 65):                strings.Repeat("á", 64),
		"a" + strings.Repeat("\U0001F600", 32): "a" + strings.Repeat("\U0001F600", 31),
		strings.Repeat("a", 127) + " b":        strings.Repeat("a", 127),
	} {
		if got := storedName(name); got != want {
			t.Errorf("storedName(%q) = %q", name, got)
		}
	}
	a, svc, srv := profileApp(t)
	long := strings.Repeat("ž", 100)
	if info, err := a.ImportSharedTunnel("page", long, testProfile); err != nil || info.Name != long[:128] {
		t.Errorf("imported: %+v, %v", info, err)
	}
	svc.tunnels["home"], svc.text["home"] = ipc.TunnelInfo{ID: "home", Name: long}, testProfile
	if info, err := a.ShareTunnel("page", "home"); err != nil || info.Name != long[:128] || srv.stored() != 1 {
		t.Errorf("shared: %+v, %v, on the server: %v", info, err, srv.names)
	}
}

// What the server refused, or was never asked, isn't there.
func TestUnanswered(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, _ := strconv.Atoi(r.Header.Get("Authorization")[len("Bearer "):])
		w.WriteHeader(status)
		_, _ = w.Write([]byte(map[int]string{401: `{"error":"invalid token"}`, 409: `{"error":"limit reached"}`, 200: `{}`, 500: `{"error":"x"}`}[status]))
	}))
	defer ts.Close()
	for status, want := range map[string]bool{"401": false, "409": false, "200": true, "500": true, "504": true} {
		if _, err := managed.NewClient(ts.URL, status).UploadUserConfig("Home", nil); err == nil || unanswered(err) != want {
			t.Errorf("HTTP %s: unanswered(%v) isn't %v", status, err, want)
		}
	}
	if _, err := managed.NewClient("http://127.0.0.1:1", "x").UploadUserConfig("Home", nil); err == nil || unanswered(err) {
		t.Errorf("never sent: %v", err)
	}
	if !unanswered(&managed.UnavailableError{Err: &net.OpError{Op: "read", Err: errors.New("connection reset")}}) {
		t.Error("the connection broke after it was sent")
	}
	if unanswered(&managed.SetupRequiredError{}) {
		t.Error("refused until the account is set up")
	}
}

// When the server doesn't take it, nothing is stored anywhere and the reason is
// shown. The person then chooses again.
func TestImportForAllDevicesRefused(t *testing.T) {
	a, svc, srv := profileApp(t)
	full := "You have reached the limit for stored profiles. Delete one you no longer need."
	srv.refuse = func(call string) (int, string) {
		if strings.HasPrefix(call, "POST") {
			return 409, full
		}
		return 0, ""
	}
	if _, err := a.ImportSharedTunnel("page", "Office", testProfile); err == nil || err.Error() != full {
		t.Errorf("limit reached: %v", err)
	}
	if len(a.mSent["page"]) != 0 {
		t.Error("what was refused counts as sent")
	}
	if !a.ManagedGetSettings().AllowPersonalImport {
		t.Error("the limit must not look like imports turned off")
	}

	// Turned off by the administrator meanwhile: then it can't stay here either.
	srv.importOK = false
	if _, err := a.ImportSharedTunnel("page", "Office", testProfile); err == nil {
		t.Error("no error although imports are turned off")
	}
	if a.ManagedGetSettings().AllowPersonalImport {
		t.Error("the app still offers imports")
	}
	if _, err := a.ImportTunnel("Office", testProfile); err == nil || err.Error() != tr("err.importsOff") {
		t.Errorf("imported on this device although imports are turned off: %v", err)
	}

	a.mSettings.ServerURL = "http://127.0.0.1:1"
	a.mClient = managed.NewClient(a.mSettings.ServerURL, "tok")
	want := strings.ReplaceAll(tr("err.serverUnreachable"), "{host}", "127.0.0.1:1")
	if _, err := a.ImportSharedTunnel("page", "Office", testProfile); err == nil || err.Error() != want {
		t.Errorf("no server: %v", err)
	}
	if svc.count() != 0 || len(a.mUserConfigs) != 0 {
		t.Error("stored somewhere else without asking")
	}
}

// The app can start while the server is away. It must not offer imports then that
// the administrator turned off before.
func TestImportsTurnedOffAreRemembered(t *testing.T) {
	a, _, srv := profileApp(t)
	for _, allowed := range []bool{false, true} {
		srv.importOK = allowed
		a.refreshManagedInfo()
		if got := NewApp().ManagedGetSettings().AllowPersonalImport; got != allowed {
			t.Errorf("allowed %v, after a restart %v", allowed, got)
		}
	}
	// A late answer of a server the app has left says nothing about the new one.
	srv.importOK = false
	srv.before = func(string) {
		a.mMu.Lock()
		a.mSettings.ServerURL = "https://other.example.com"
		a.mMu.Unlock()
	}
	a.refreshManagedInfo()
	if !a.ManagedGetSettings().AllowPersonalImport {
		t.Error("another server's policy was taken")
	}
}

func TestImportForThisDeviceTellsTheServerNothing(t *testing.T) {
	a, svc, srv := profileApp(t)
	info, err := a.ImportTunnel("Home", testProfile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(info.ID, uconfPrefix) || !svc.has(info.ID) {
		t.Errorf("not in the service: %+v", info)
	}
	if len(srv.calls) != 0 {
		t.Errorf("the server was asked: %v", srv.calls)
	}
	svc.onSave = &ipc.RPCError{Message: ipc.ErrNotSaved.Error()}
	if _, err := a.ImportTunnel("Home", testProfile); err == nil || err.Error() != tr("err.profileNotSaved") {
		t.Errorf("not saved: %v", err)
	}
	svc.onSave = nil

	// Without a server there is no administrator who could turn it off.
	a.mSettings.ServerURL, a.mClient, a.mAllowImport = "", nil, false
	if _, err := a.ImportTunnel("Home", testProfile); err != nil {
		t.Errorf("without a server: %v", err)
	}
	if _, err := a.ImportSharedTunnel("page", "Home", testProfile); err == nil {
		t.Error("shared without a sign-in")
	}
}

func TestShareTunnel(t *testing.T) {
	a, svc, srv := profileApp(t)
	svc.add("home", ipc.StatusDisconnected, testProfile)
	info, err := a.ShareTunnel("page", "home")
	if err != nil {
		t.Fatal(err)
	}
	if svc.has("home") {
		t.Error("the copy on this device is still there")
	}
	list := shown(t, a)
	if _, ok := list[info.ID]; !ok || len(list) != 1 || info.Name != "Home" {
		t.Errorf("shared as %+v, list %v", info, list)
	}
	plain, err := openProfile(srv.key, srv.content[strings.TrimPrefix(info.ID, uconfPrefix)])
	if err != nil || string(plain) != testProfile {
		t.Errorf("the server has %q, %v", plain, err)
	}
}

// The copy on this device is the only one until the shared one was opened.
func TestShareTunnelKeepsTheLocalOneWhenAnythingFails(t *testing.T) {
	fail := func(start string) func(string) (int, string) {
		return func(call string) (int, string) {
			if strings.HasPrefix(call, start) {
				return 500, "internal server error"
			}
			return 0, ""
		}
	}
	const unchecked, connected = "download fails", "connected meanwhile"
	for name, prepare := range map[string]func(*App, *profileService, *profileServer){
		"in use": func(_ *App, svc *profileService, _ *profileServer) { svc.add("home", ipc.StatusConnected, testProfile) },
		"coming up": func(_ *App, svc *profileService, _ *profileServer) {
			svc.add("home", ipc.StatusConnecting, testProfile)
		},
		"no list":       func(_ *App, _ *profileService, srv *profileServer) { srv.refuse = fail("GET /user/configs") },
		"no key":        func(_ *App, _ *profileService, srv *profileServer) { srv.refuse = fail("GET /user/config-key") },
		"upload fails":  func(_ *App, _ *profileService, srv *profileServer) { srv.refuse = fail("POST /user/configs") },
		unchecked:       func(_ *App, _ *profileService, srv *profileServer) { srv.refuse = fail("GET /user/configs/") },
		"other content": func(_ *App, _ *profileService, srv *profileServer) { srv.replaceKeyAfter("POST") },
		connected: func(_ *App, svc *profileService, srv *profileServer) {
			srv.before = func(call string) {
				if strings.HasPrefix(call, "GET /user/configs/") {
					svc.add("home", ipc.StatusConnected, testProfile)
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, svc, srv := profileApp(t)
			svc.add("home", ipc.StatusDisconnected, testProfile)
			prepare(a, svc, srv)
			info, err := a.ShareTunnel("page", "home")
			if err == nil {
				t.Fatalf("shared: %+v", info)
			}
			if !svc.has("home") {
				t.Error("the profile on this device was deleted")
			}
			if name == "in use" || name == "coming up" {
				if n := srv.called("POST"); n != 0 {
					t.Error("sent to the server although it is in use")
				}
			}
			// Only one that couldn't be checked stays, and the person is told.
			mayStay := name == unchecked || name == connected
			if srv.stored() == 1 != mayStay || strings.HasSuffix(err.Error(), " "+tr("err.profileCopyMayStay")) != mayStay {
				t.Errorf("%d copies on the server, and the person reads: %v", srv.stored(), err)
			}
		})
	}
}

// The service can't delete the file. The profile is still here, so the person has to
// know, also when it was only to go because it is shared now.
func TestProfileThatCannotBeDeletedHere(t *testing.T) {
	a, svc, _ := profileApp(t)
	svc.add("home", ipc.StatusDisconnected, testProfile)
	svc.onDelete = &ipc.RPCError{Message: ipc.ErrNotDeleted.Error()}
	if err := a.DeleteTunnel("home"); err == nil || err.Error() != tr("err.profileNotDeleted") {
		t.Errorf("deleted: %v", err)
	}
	told := lost(t, a)
	info, err := a.ShareTunnel("page", "home")
	if err != nil {
		t.Fatal(err)
	}
	if list := shown(t, a); len(list) != 2 || list["home"] == "" || list[info.ID] == "" {
		t.Errorf("list %v", list)
	}
	if want := "wgprofile.lost: Home: " + tr("err.profileNotDeleted"); len(told()) != 1 || told()[0] != want {
		t.Errorf("told %q, want %q", told(), want)
	}
}

// Its copy here goes in a moment, so nothing else may happen to it.
func TestProfileBeingShared(t *testing.T) {
	a, svc, srv := profileApp(t)
	svc.add("home", ipc.StatusDisconnected, testProfile)
	srv.before = func(call string) {
		if !strings.HasPrefix(call, "GET /user/configs/") {
			return
		}
		_, again := a.ShareTunnel("page", "home")
		for what, err := range map[string]error{"shared again": again, "deleted": a.DeleteTunnel("home"), "connected": a.ConnectTunnel("home")} {
			if err == nil || err.Error() != tr("err.profileSharing") {
				t.Errorf("%s: %v", what, err)
			}
		}
	}
	if _, err := a.ShareTunnel("page", "home"); err != nil {
		t.Fatal(err)
	}
	if svc.count() != 0 || srv.stored() != 1 {
		t.Errorf("%d here, %d on the server", svc.count(), srv.stored())
	}
	// Afterwards it is free again.
	svc.add("home", ipc.StatusDisconnected, testProfile)
	if err := a.ConnectTunnel("home"); err != nil {
		t.Error(err)
	}
	if err := a.DeleteTunnel("home"); err != nil {
		t.Error(err)
	}
}

// Signing out doesn't wait for a profile that is being shared: the one here stays, and
// what is on the server already is used by the next sharing.
func TestSigningOutWhileStoring(t *testing.T) {
	for during, uploads := range map[string]int{"GET /user/config-key": 0, "POST /user/configs": 1, "GET /user/configs/": 1} {
		t.Run(during, func(t *testing.T) {
			a, svc, srv := profileApp(t)
			svc.add("home", ipc.StatusDisconnected, testProfile)
			srv.before = func(call string) {
				if strings.HasPrefix(call, during) {
					srv.before = nil
					// The call goes on only after this, so waiting for it would take forever.
					if err := a.ManagedLogout(); err != nil {
						t.Error(err)
					}
				}
			}
			if _, err := a.ShareTunnel("page", "home"); err == nil || !signInOver(err) {
				t.Errorf("error %v", err)
			}
			if !svc.has("home") || srv.stored() != uploads || srv.called("DELETE") != 0 || len(a.mUserConfigs) != 0 || len(a.mSent) != 0 {
				t.Errorf("%d here, %d on the server, list %v", svc.count(), srv.stored(), a.mUserConfigs)
			}
			eventually(t, "the server is told", func() bool { return srv.called("POST /auth/logout") == 1 })

			srv.mu.Lock()
			srv.out = false
			srv.mu.Unlock()
			a.mMu.Lock()
			a.mClient = managed.NewClient(a.mSettings.ServerURL, "tok")
			a.mMu.Unlock()
			if _, err := a.ShareTunnel("page", "home"); err != nil || svc.has("home") || srv.stored() != 1 || srv.called("POST /user/configs") != 1 {
				t.Errorf("shared again: %v, %d on the server after %v", err, srv.stored(), srv.calls)
			}
		})
	}
}

// The same in the last moment, when the profile is known to open already.
func TestProfileOfThePersonBeforeIsNotListed(t *testing.T) {
	a, _, _ := profileApp(t)
	mc := a.mClient
	if err := a.ManagedLogout(); err != nil {
		t.Fatal(err)
	}
	a.addSharedProfile(mc, "page", "p1", "Office")
	if len(a.mUserConfigs) != 0 {
		t.Errorf("list %v", a.mUserConfigs)
	}
}

// signInOver: the window shows nothing for these, see signInEnded in pushApproval.ts.
func signInOver(err error) bool {
	return errors.Is(err, managed.ErrAuthInvalid) || errors.Is(err, errNotSignedIn)
}

// The sign-in runs out while a profile is being stored. The person reads that, and
// that a copy may be there.
func TestSignInRunsOutWhileStoring(t *testing.T) {
	a, svc, srv := profileApp(t)
	svc.add("home", ipc.StatusDisconnected, testProfile)
	srv.refuse = func(call string) (int, string) {
		if strings.HasPrefix(call, "GET /user/configs/") {
			return 401, "invalid token"
		}
		return 0, ""
	}
	_, err := a.ShareTunnel("page", "home")
	if want := tr("err.sessionExpired") + " " + tr("err.profileCopyMayStay"); err == nil || err.Error() != want {
		t.Errorf("error %v, want %s", err, want)
	}
	if !svc.has("home") || srv.stored() != 1 {
		t.Errorf("%d here, %d on the server", svc.count(), srv.stored())
	}
	if err := a.KeepOnlyHere("page", "home"); err == nil || err.Error() != tr("err.profileCopyMayStay") {
		t.Errorf("only here, signed out: %v", err)
	}
}

// "Only on this device", after it failed for all of them: the copy goes from the
// server, or the person reads that it didn't.
func TestKeepOnlyHere(t *testing.T) {
	const list, download = "GET /user/configs", "GET /user/configs/"
	for _, c := range []struct {
		answered bool // the upload; if not, the app doesn't know the copy's ID
		fails    string
		text     string
	}{
		{true, "", ""},
		{true, list, ""},
		{true, "DELETE", "err.profileCopyLeft"},
		{false, "", ""},
		{false, "DELETE", "err.profileCopyLeft"},
		{false, list, "err.profileCopyMayStay"},
		{false, download, "err.profileCopyMayStay"},
	} {
		t.Run(fmt.Sprintf("answered %v, %q fails", c.answered, c.fails), func(t *testing.T) {
			a, svc, srv := profileApp(t)
			svc.add("home", ipc.StatusDisconnected, testProfile)
			srv.lost = !c.answered
			srv.failAfter("POST", list)
			for _, page := range []string{"page", "earlier page"} {
				if _, err := a.ImportSharedTunnel(page, "Home", testProfile+"PersistentKeepalive = "+strconv.Itoa(len(page))+"\n"); err == nil {
					t.Fatal("stored")
				}
				srv.calls = nil // the next one is sent too
			}
			srv.add("other", "Home", unbase64(t, oldAndroidVector)) // another device's
			srv.refuse = nil
			_ = a.syncServerConfigs(a.mClient) // the list has them meanwhile
			if srv.stored() != 3 || len(a.mUserConfigs) != 3 {
				t.Fatalf("on the server: %v", srv.names)
			}

			if c.fails != "" {
				srv.fail(c.fails)
			}
			for len(a.pollKick) > 0 {
				<-a.pollKick
			}
			err := a.KeepOnlyHere("page", "home")
			if c.text != "" {
				if err == nil || err.Error() != tr(c.text) || srv.stored() != 3 || len(a.mUserConfigs) != 3 {
					t.Errorf("%v, on the server %v, list %v", err, srv.names, a.mUserConfigs)
				}
			} else if err != nil || srv.stored() != 2 || srv.names["other"] == "" || len(a.mUserConfigs) != 2 {
				t.Errorf("%v, on the server %v, list %v", err, srv.names, a.mUserConfigs)
			}
			if len(a.pollKick) == 0 {
				t.Error("the list isn't read again")
			}
			if a.mSent["earlier page"] == nil {
				t.Error("the copy of another page isn't this one's to delete")
			}
			srv.calls = nil
			if err := a.KeepOnlyHere("page", "home"); err != nil || len(srv.calls) != 0 {
				t.Errorf("nothing was sent: %v, %v", err, srv.calls)
			}
		})
	}
}

// The person tries one file on the import page, then another one, corrects that and
// keeps it only here. Its own copies go. The one of the first file stays, as that file
// isn't here, and the person reads it.
func TestKeepOnlyHereAfterAnotherFile(t *testing.T) {
	const download, upload = "GET /user/configs/", "POST /user/configs"
	another := strings.Replace(testProfile, testProfileKey, base64.StdEncoding.EncodeToString(vectorKey()), 1)
	corrected := strings.Replace(testProfile, "10.0.0.2/32", "10.0.0.3/32", 1)
	for _, c := range []struct {
		name  string // of the second file
		here  string // the ID it has here
		fails string
		left  int
		text  string
	}{
		{"Home", "home", "", 1, "err.profileCopyMayStay"},
		{"Office", "home", "", 1, "err.profileCopyMayStay"},
		{"Office", "home", "DELETE", 3, "err.profileCopyLeft"},
		{"Office", "gone", "", 3, "err.profileCopyMayStay"}, // its copies are the only ones
	} {
		t.Run(fmt.Sprintf("as %s, %s, %q fails", c.name, c.here, c.fails), func(t *testing.T) {
			a, svc, srv := profileApp(t)
			first := ""
			for i, text := range []string{another, testProfile, corrected} {
				sent := false
				srv.refuse = func(call string) (int, string) { // stored, but it can't be checked
					sent = sent || call == upload
					if sent && strings.HasPrefix(call, download) {
						return 503, "Not now."
					}
					return 0, ""
				}
				name := c.name
				if i == 0 {
					name = "Home"
				}
				if _, err := a.ImportSharedTunnel("page", name, text); err == nil || srv.stored() != i+1 {
					t.Fatalf("%v, on the server: %v", err, srv.names)
				}
				if i == 0 {
					first = slices.Collect(maps.Keys(srv.names))[0]
				}
			}
			srv.refuse = nil
			if c.fails != "" {
				srv.fail(c.fails)
			}
			svc.add("home", ipc.StatusDisconnected, corrected)
			if err := a.KeepOnlyHere("page", c.here); err == nil || err.Error() != tr(c.text) {
				t.Errorf("error %v", err)
			}
			if srv.stored() != c.left || srv.names[first] == "" {
				t.Errorf("on the server: %v, first %s", srv.names, first)
			}
		})
	}

	t.Run("the second one was never sent", func(t *testing.T) {
		a, svc, srv := profileApp(t)
		srv.failAfter("POST", download)
		_, _ = a.ImportSharedTunnel("page", "Home", another)
		srv.fail(upload)
		_, _ = a.ImportSharedTunnel("page", "Home", testProfile)
		srv.refuse = nil
		svc.add("home", ipc.StatusDisconnected, testProfile)
		if err := a.KeepOnlyHere("page", "home"); err == nil || err.Error() != tr("err.profileCopyMayStay") || srv.stored() != 1 {
			t.Errorf("%v, on the server: %v", err, srv.names)
		}
	})
	t.Run("the first one is known to be gone", func(t *testing.T) {
		a, svc, srv := profileApp(t)
		srv.altered = true
		if _, err := a.ImportSharedTunnel("page", "Home", another); err == nil || srv.stored() != 0 || len(a.mSent) != 0 {
			t.Fatalf("%v, on the server: %v", err, srv.names)
		}
		svc.add("home", ipc.StatusDisconnected, testProfile)
		if err := a.KeepOnlyHere("page", "home"); err != nil {
			t.Errorf("the person reads about a copy that isn't there: %v", err)
		}
	})
}

// It is shared again while its copy is still being deleted. That must not find the copy
// and delete the one here: then it would be nowhere.
func TestSharingWhileTheCopyIsDeleted(t *testing.T) {
	a, svc, srv := profileApp(t)
	svc.add("home", ipc.StatusDisconnected, testProfile)
	srv.failAfter("POST", "GET /user/configs/")
	if _, err := a.ShareTunnel("page", "home"); err == nil || srv.stored() != 1 {
		t.Fatalf("%v, on the server: %v", err, srv.names)
	}
	srv.refuse = nil
	srv.before = func(call string) {
		if strings.HasPrefix(call, "DELETE") {
			if _, err := a.ShareTunnel("next page", "home"); err == nil || err.Error() != tr("err.profileSharing") {
				t.Errorf("shared: %v", err)
			}
			if err := a.ConnectTunnel("home"); err != nil {
				t.Errorf("connecting has nothing to do with it: %v", err)
			}
		}
	}
	if err := a.KeepOnlyHere("page", "home"); err != nil || !svc.has("home") || srv.stored() != 0 {
		t.Errorf("%v, %d here, on the server: %v", err, svc.count(), srv.names)
	}
	_ = a.DisconnectTunnel("home")
	srv.before = nil
	if _, err := a.ShareTunnel("next page", "home"); err != nil {
		t.Errorf("afterwards: %v", err)
	}
}

func TestConnectSharedProfile(t *testing.T) {
	a, svc, srv := profileApp(t)
	key := shared(t, a, srv, "p1")
	if n := srv.called("GET /user/configs/"); n != 0 {
		t.Error("the content was fetched before it is needed")
	}
	if err := a.ConnectTunnel(key); err != nil {
		t.Fatal(err)
	}
	if shown(t, a)[key] != ipc.StatusConnected {
		t.Errorf("list: %v", shown(t, a))
	}
	for id, tunnel := range svc.tunnels {
		if !tunnel.Ephemeral {
			t.Error("a shared profile was given to the service to keep")
		}
		if !strings.Contains(svc.text[id], testProfileKey) {
			t.Error("another text was connected")
		}
	}
	if err := a.DisconnectTunnel(key); err != nil || svc.count() != 0 {
		t.Errorf("after disconnecting: %d tunnels, %v", svc.count(), err)
	}
	if err := a.ConnectTunnel(key); err != nil {
		t.Error(err)
	}
	if n := srv.called("GET /user/configs/"); n != 2 {
		t.Errorf("fetched %d times for two connects", n)
	}
}

// Nothing comes through an unused connection without a keepalive, and a one-time
// tunnel like that would be taken for dead.
func TestConnectedSharedProfileIsKeptAlive(t *testing.T) {
	a, svc, srv := profileApp(t)
	key := shared(t, a, srv, "p1")
	if err := a.ConnectTunnel(key); err != nil {
		t.Fatal(err)
	}
	if text := svc.text[a.mUserConfigTunnels[key]]; !strings.Contains(text, "PersistentKeepalive = 25") {
		t.Error("connected without a keepalive")
	}
}

func TestConnectSharedProfileFails(t *testing.T) {
	a, svc, srv := profileApp(t)
	key := shared(t, a, srv, "p1")

	srv.content["p1"] = unbase64(t, oldAndroidVector)
	a.mConfigKey = vectorKey()
	srv.fail("GET /user/config-key") // no other key would help
	if err := a.ConnectTunnel(key); err == nil || err.Error() != tr("err.profileOldAndroid") {
		t.Errorf("stored by an old Android app: %v", err)
	}
	srv.refuse = nil

	// The key kept from before is out of date. Nobody must read "delete it" then.
	srv.content["p1"] = unbase64(t, profileVector)
	a.mConfigKey = make([]byte, 32)
	if err := a.ConnectTunnel(key); err != nil {
		t.Errorf("the key kept here is out of date: %v", err)
	}
	_ = a.DisconnectTunnel(key)
	a.mConfigKey = make([]byte, 32)
	srv.fail("GET /user/config-key")
	if err := a.ConnectTunnel(key); err == nil || err.Error() != "The server is being updated. Try again in a minute." {
		t.Errorf("no new key: %v", err)
	}
	srv.refuse = nil
	srv.content["p1"], _ = wgcrypto.EncryptAES256GCM(bytes.Repeat([]byte{9}, 32), []byte(testProfile))
	if err := a.ConnectTunnel(key); err == nil || err.Error() != tr("err.profileUnreadable") {
		t.Errorf("stored with another key: %v", err)
	}
	srv.content["p1"] = unbase64(t, profileVector)

	// The service says why, in the words it also sends as an event: shown once.
	svc.onConnect = &ipc.RPCError{Message: "Can't connect: Home also uses 10.0.0.0/24."}
	if err := a.ConnectTunnel(key); err == nil || err.Error() != svc.onConnect.Message {
		t.Errorf("refused by the service: %v", err)
	}
	if svc.count() != 0 || len(a.mUserConfigTunnels) != 0 {
		t.Error("a tunnel that never connected stays")
	}

	srv.remove("p1")
	if err := a.ConnectTunnel(key); err == nil || err.Error() != tr("err.profileDeleted") {
		t.Errorf("deleted on another device: %v", err)
	}
	if len(shown(t, a)) != 0 {
		t.Error("a deleted profile stays on the list")
	}
}

// The server answers 404 when a profile was deleted, when an older Android app stored
// it again under another ID, and up to 0.7.37 also when reading it failed. The list
// says which it is.
func TestSharedProfileIsNotGiven(t *testing.T) {
	const again = `“Office” has changed on the server. Connect it again from the list.`
	setLanguage(t, langEN)
	for name, c := range map[string]struct {
		change func(*testing.T, *App, *profileServer)
		want   string
		listed string
	}{
		"reading failed": {func(*testing.T, *App, *profileServer) {}, "127.0.0.1 has a problem right now (HTTP 404). Try again in a moment.", "uconf:p1"},
		"deleted":        {func(_ *testing.T, _ *App, srv *profileServer) { srv.remove("p1") }, trIn(langEN, "err.profileDeleted"), ""},
		"stored again": {func(t *testing.T, _ *App, srv *profileServer) {
			srv.remove("p1")
			srv.add("p2", "Office", unbase64(t, profileVector))
		}, again, "uconf:p2"},
		"no list": {func(_ *testing.T, _ *App, srv *profileServer) {
			srv.remove("p1")
			srv.failAfter("GET /user/configs/", "GET /user/configs")
		}, "The server is being updated. Try again in a minute.", "uconf:p1"},
		"signed out": {func(_ *testing.T, a *App, srv *profileServer) {
			srv.before = func(call string) {
				if call == "GET /user/configs" {
					srv.before = nil
					_ = a.ManagedLogout()
				}
			}
		}, "not logged in", ""},
	} {
		t.Run(name, func(t *testing.T) {
			a, svc, srv := profileApp(t)
			key := shared(t, a, srv, "p1")
			c.change(t, a, srv)
			refuse := srv.refuse
			srv.refuse = func(call string) (int, string) {
				if call == "GET /user/configs/p1" {
					return 404, "config not found"
				}
				if refuse != nil {
					return refuse(call)
				}
				return 0, ""
			}
			told := events(t, a)
			err := a.ConnectTunnel(key)
			if err == nil || regexp.MustCompile(`:\d+ `).ReplaceAllString(err.Error(), " ") != c.want {
				t.Errorf("error %v, want %s", err, c.want)
			}
			if list := slices.Collect(maps.Keys(shown(t, a))); strings.Join(list, " ") != c.listed || svc.count() != 0 {
				t.Errorf("list %v, want %s", list, c.listed)
			}
			if changed := name == "deleted" || name == "stored again"; slices.Contains(told(), "servers.changed") != changed {
				t.Errorf("the window was told %q", told())
			}
		})
	}
}

// A connect takes a moment. When the person signs out or the profile is deleted
// meanwhile, nothing would end the connection any more.
func TestConnectSharedProfileOvertaken(t *testing.T) {
	for want, meanwhile := range map[string]func(*App, *profileServer){
		"not logged in": func(a *App, _ *profileServer) {
			mc := a.mClient
			go a.ManagedLogout() // it asks the service too, which answers one call at a time
			for a.signedIn(mc) {
				time.Sleep(time.Millisecond)
			}
		},
		tr("err.profileDeleted"): func(a *App, srv *profileServer) {
			srv.remove("p1")
			_ = a.syncServerConfigs(a.mClient)
		},
		changedText("Office"): func(a *App, srv *profileServer) {
			srv.remove("p1")
			srv.add("p2", "Office", nil)
			_ = a.syncServerConfigs(a.mClient)
		},
	} {
		t.Run(want, func(t *testing.T) {
			a, svc, srv := profileApp(t)
			key := shared(t, a, srv, "p1")
			done := make(chan struct{})
			svc.onImport = func() {
				meanwhile(a, srv)
				close(done)
			}
			err := a.ConnectTunnel(key)
			<-done
			if _, listed := shown(t, a)[key]; err == nil || err.Error() != want || svc.count() != 0 || listed {
				t.Errorf("error %v, %d tunnels, list %v", err, svc.count(), shown(t, a))
			}
		})
	}
}

func TestDeleteSharedProfile(t *testing.T) {
	a, svc, srv := profileApp(t)
	key := shared(t, a, srv, "p1")
	if err := a.ConnectTunnel(key); err != nil {
		t.Fatal(err)
	}
	srv.refuse = func(call string) (int, string) {
		if strings.HasPrefix(call, "DELETE") {
			return 503, "The server is being updated. Try again in a minute."
		}
		return 0, ""
	}
	if err := a.DeleteTunnel(key); err == nil || err.Error() != "The server is being updated. Try again in a minute." {
		t.Errorf("the server couldn't delete it: %v", err)
	}
	if shown(t, a)[key] != ipc.StatusConnected || a.mUserConfigs[key] != "Office" {
		t.Error("gone from this device although the others still have it")
	}
	srv.refuse = nil
	if err := a.DeleteTunnel(key); err != nil {
		t.Fatal(err)
	}
	if srv.stored() != 0 || svc.count() != 0 || len(shown(t, a)) != 0 {
		t.Errorf("%d on the server, %d tunnels, list %v", srv.stored(), svc.count(), shown(t, a))
	}
	// Someone else was faster: it is gone, which is what was asked for.
	a.mUserConfigs[key] = "Office"
	if err := a.DeleteTunnel(key); err != nil || len(a.mUserConfigs) != 0 {
		t.Errorf("already deleted: %v, list %v", err, a.mUserConfigs)
	}
}

func TestDeletedOnAnotherDevice(t *testing.T) {
	a, svc, srv := profileApp(t)
	key := shared(t, a, srv, "p1")
	other := shared(t, a, srv, "p2")
	if err := a.ConnectTunnel(key); err != nil {
		t.Fatal(err)
	}
	told := lost(t, a)

	srv.remove("p1")
	srv.remove("p2")
	if err := a.syncServerConfigs(a.mClient); err != nil {
		t.Fatal(err)
	}
	if svc.count() != 0 || len(shown(t, a)) != 0 {
		t.Errorf("%d tunnels, list %v (%s)", svc.count(), shown(t, a), other)
	}
	// Only the one that was connected is worth a message.
	if want := "wgprofile.lost: Office: " + tr("err.profileDeletedInUse"); len(told()) != 1 || told()[0] != want {
		t.Errorf("told %q, want %q", told(), want)
	}
}

// Its connection ends too, but nobody must read that it was deleted.
func TestStoredAgainOnAnotherDevice(t *testing.T) {
	a, svc, srv := profileApp(t)
	key := shared(t, a, srv, "p1")
	if err := a.ConnectTunnel(key); err != nil {
		t.Fatal(err)
	}
	told := lost(t, a)
	shared(t, a, srv, "p2") // the new one is there before the old one goes
	srv.remove("p1")
	if err := a.syncServerConfigs(a.mClient); err != nil {
		t.Fatal(err)
	}
	if list := shown(t, a); svc.count() != 0 || len(list) != 1 || list["uconf:p2"] == "" {
		t.Errorf("%d tunnels, list %v", svc.count(), list)
	}
	if want := "wgprofile.lost: : " + changedText("Office"); len(told()) != 1 || told()[0] != want {
		t.Errorf("told %q, want %q", told(), want)
	}
}

// events records what the window is told, from now on.
func events(t *testing.T, a *App) func() []string {
	var mu sync.Mutex
	var told []string
	original := emitEvent
	emitEvent = func(_ context.Context, event string, data ...interface{}) {
		mu.Lock()
		defer mu.Unlock()
		if len(data) > 0 {
			if m, ok := data[0].(map[string]string); ok {
				event += ": " + m["name"] + ": " + m["reason"]
			}
		}
		told = append(told, event)
	}
	a.ctx = context.Background()
	t.Cleanup(func() { emitEvent = original })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(told)
	}
}

// lost is events with only the connections that ended.
func lost(t *testing.T, a *App) func() []string {
	told := events(t, a)
	return func() []string {
		return slices.DeleteFunc(told(), func(e string) bool { return !strings.HasPrefix(e, "wgprofile.lost") })
	}
}

func setLanguage(t *testing.T, lang string) {
	(&App{}).SetUILanguage(lang)
	t.Cleanup(func() { (&App{}).SetUILanguage("") })
}

// An answer of the server that is older than a change made here doesn't undo it.
func TestSyncDoesNotUndoAChange(t *testing.T) {
	during := func(srv *profileServer, change func()) {
		var once sync.Once
		srv.before = func(call string) {
			if call == "GET /user/configs" {
				once.Do(change)
			}
		}
	}
	t.Run("signed out", func(t *testing.T) {
		a, _, srv := profileApp(t)
		srv.add("p1", "Office", unbase64(t, profileVector))
		during(srv, func() { _ = a.ManagedLogout() })
		if err := a.syncServerConfigs(a.mClient); err != nil || len(a.mUserConfigs) != 0 {
			t.Errorf("after signing out: %v, %v", a.mUserConfigs, err)
		}
	})
	t.Run("imported", func(t *testing.T) {
		a, _, srv := profileApp(t)
		during(srv, func() { // the server's answer doesn't have this one
			a.addSharedProfile(a.mClient, "page", "new", "New")
		})
		if err := a.syncServerConfigs(a.mClient); err != nil || a.mUserConfigs["uconf:new"] == "" {
			t.Errorf("just imported: %v, %v", a.mUserConfigs, err)
		}
	})
	t.Run("asked twice", func(t *testing.T) {
		a, _, srv := profileApp(t)
		srv.before = func(string) { // an answer that is on the way for long
			srv.before = nil
			srv.add("p1", "Office", unbase64(t, profileVector))
			if err := a.syncServerConfigs(a.mClient); err != nil || len(a.mUserConfigs) != 1 {
				t.Errorf("the newer answer: %v, %v", a.mUserConfigs, err)
			}
			srv.remove("p1")
		}
		if err := a.syncServerConfigs(a.mClient); err != nil || len(a.mUserConfigs) != 1 {
			t.Errorf("the older answer: %v, %v", a.mUserConfigs, err)
		}
		if err := a.syncServerConfigs(a.mClient); err != nil || len(a.mUserConfigs) != 0 {
			t.Errorf("the next answer: %v, %v", a.mUserConfigs, err)
		}
	})
	t.Run("not checked yet", func(t *testing.T) {
		a, _, srv := profileApp(t)
		srv.before = func(call string) {
			if strings.HasPrefix(call, "GET /user/configs/") {
				if err := a.syncServerConfigs(a.mClient); err != nil || len(a.mUserConfigs) != 0 {
					t.Errorf("listed before it is checked: %v, %v", a.mUserConfigs, err)
				}
			}
		}
		if _, err := a.ImportSharedTunnel("page", "Home", testProfile); err != nil || len(a.mUserConfigs) != 1 {
			t.Errorf("afterwards: %v, %v", a.mUserConfigs, err)
		}
	})
	t.Run("asked while deleting", func(t *testing.T) {
		a, _, srv := profileApp(t)
		key := shared(t, a, srv, "p1")
		asked, deleted, answered := make(chan bool), make(chan bool), make(chan error)
		srv.before = func(call string) {
			if call == "GET /user/configs" {
				close(asked)
				<-deleted
				srv.add("p1", "Office", nil) // as the server saw it when it was asked
			} else {
				go func() { answered <- a.syncServerConfigs(a.mClient) }()
				<-asked
			}
		}
		if err := a.DeleteTunnel(key); err != nil {
			t.Error(err)
		}
		close(deleted)
		if err := <-answered; err != nil || len(a.mUserConfigs) != 0 {
			t.Errorf("%v, %v", a.mUserConfigs, err)
		}
	})
	t.Run("deleted", func(t *testing.T) {
		a, _, srv := profileApp(t)
		key := shared(t, a, srv, "p1")
		during(srv, func() { // the server's answer still has it
			_ = a.DeleteTunnel(key)
			srv.add("p1", "Office", nil)
		})
		if err := a.syncServerConfigs(a.mClient); err != nil || len(a.mUserConfigs) != 0 {
			t.Errorf("just deleted: %v, %v", a.mUserConfigs, err)
		}
	})
}

func TestSigningOutEndsSharedProfilesOnly(t *testing.T) {
	a, svc, srv := profileApp(t)
	key := shared(t, a, srv, "p1")
	shared(t, a, srv, "p2")
	svc.add("home", ipc.StatusConnected, testProfile)
	if err := a.ConnectTunnel(key); err != nil {
		t.Fatal(err)
	}
	if err := a.ManagedLogout(); err != nil {
		t.Fatal(err)
	}
	if list := shown(t, a); len(list) != 1 || list["home"] != ipc.StatusConnected {
		t.Errorf("after signing out: %v", list)
	}
	if svc.count() != 1 || a.mConfigKey != nil {
		t.Error("something of the shared profiles is left")
	}
}

// The key belongs to the person. One that arrives late must not be used for the
// next one, whose other devices couldn't open anything stored with it.
func TestKeyOfAnotherPersonIsNotKept(t *testing.T) {
	a, _, srv := profileApp(t)
	srv.before = func(call string) {
		if call == "GET /user/config-key" {
			_ = a.ManagedLogout()
		}
	}
	if _, err := a.getOrFetchConfigKey(a.mClient); err != nil || a.mConfigKey != nil {
		t.Errorf("kept %d bytes, %v", len(a.mConfigKey), err)
	}
	a.mConfigKey = vectorKey() // the wizard can register with another server while signed in
	a.signedInLocked(&managed.LoginResponse{Token: "new"})
	if a.mConfigKey != nil {
		t.Error("the key is kept after a new sign-in")
	}
}

// Also when the sign-in had run out before: someone with the same name on the new
// server is someone else.
func TestChangingTheServerEndsSharedProfiles(t *testing.T) {
	for name, change := range map[string]func(a *App, newURL string) error{
		"saved":      (*App).ManagedSaveServerURL,
		"registered": func(a *App, newURL string) error { return a.ManagedRegisterDevice(newURL, "PC") },
	} {
		for _, ranOut := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, sign-in ran out %v", name, ranOut), func(t *testing.T) {
				a, svc, srv := profileApp(t)
				other := httptest.NewServer(&profileServer{importOK: true})
				defer other.Close()
				key := shared(t, a, srv, "p1")
				if err := a.ConnectTunnel(key); err != nil {
					t.Fatal(err)
				}
				if ranOut {
					a.softLogout(a.mClient)
				}
				if err := change(a, a.mSettings.ServerURL+"/"); err != nil || svc.count() != 1 {
					t.Fatalf("the same server: %d tunnels, %v", svc.count(), err)
				}
				if err := change(a, other.URL); err != nil {
					t.Fatal(err)
				}
				if svc.count() != 0 || a.mConfigKey != nil || len(a.mUserConfigs) != 0 {
					t.Errorf("%d tunnels, list %v", svc.count(), a.mUserConfigs)
				}
				if s := a.ManagedGetSettings(); s.LoggedIn || s.Username != "" || a.mClient != nil {
					t.Errorf("the old sign-in is still there: %+v", s)
				}
			})
		}
	}
}

// What the person kept only on this device can be the only copy.
func TestRemovedDeviceKeepsLocalProfiles(t *testing.T) {
	a, svc, srv := profileApp(t)
	key := shared(t, a, srv, "p1")
	svc.add("home", ipc.StatusConnected, testProfile)
	svc.add("lab", ipc.StatusDisconnected, testProfile)
	if err := a.ConnectTunnel(key); err != nil {
		t.Fatal(err)
	}
	if _, err := a.client.ImportEphemeralTunnel("Session", testProfile); err != nil {
		t.Fatal(err)
	}
	svc.openVPN = []string{"assigned:o1", "local:o2"}
	keyFile := legacyDaemonKeyPath(t) // of an old version: the only key of the saved profiles
	if err := os.WriteFile(keyFile, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	srv.refuse = func(string) (int, string) { return 401, "unknown device" }
	if err := a.syncServerConfigs(a.mClient); a.handleManagedAuthError(a.mClient, err) == nil {
		t.Fatalf("not taken as removed: %v", err)
	}
	if list := shown(t, a); len(list) != 2 || list["home"] != ipc.StatusConnected || list["lab"] != ipc.StatusDisconnected || svc.openVPNs() != "local:o2" {
		t.Errorf("list %v, OpenVPN %s", list, svc.openVPNs())
	}
	if len(a.mUserConfigs) != 0 || a.mClient != nil || a.mSettings.ServerURL != "" {
		t.Errorf("the server's profiles are still there: %v", a.mUserConfigs)
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Errorf("the key of the saved profiles: %v", err)
	}
}

// Only a complete list says that a profile was deleted.
func TestUnreadableListDeletesNothing(t *testing.T) {
	a, svc, srv := profileApp(t)
	key := shared(t, a, srv, "p1")
	if err := a.ConnectTunnel(key); err != nil {
		t.Fatal(err)
	}
	for status, body := range map[int][]string{200: {`null`, `{}`, `[{"id":`, ``, `<html>`}, 404: {`<html>`}, 500: {`{"error":"x"}`}} {
		for _, text := range body {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(text))
			}))
			mc := managed.NewClient(ts.URL, "tok")
			a.mClient = mc
			if err := a.syncServerConfigs(mc); err == nil || len(a.mUserConfigs) != 1 || svc.count() != 1 {
				t.Errorf("HTTP %d %q: error %v, list %v, %d tunnels", status, text, err, a.mUserConfigs, svc.count())
			}
			ts.Close()
		}
	}
}

// A sign-in that ran out isn't a sign-out: what is connected stays, until someone
// else signs in.
func TestSignInRunsOut(t *testing.T) {
	a, svc, srv := profileApp(t)
	key := shared(t, a, srv, "p1")
	shared(t, a, srv, "p2")
	if err := a.ConnectTunnel(key); err != nil {
		t.Fatal(err)
	}
	mc := a.mClient
	srv.refuse = func(string) (int, string) { return 401, "invalid token" }
	if err := a.syncServerConfigs(mc); a.handleManagedAuthError(a.mClient, err) == nil {
		t.Fatalf("the sign-in is still good: %v", err)
	}
	if list := shown(t, a); len(list) != 1 || list[key] != ipc.StatusConnected {
		t.Errorf("after the sign-in ran out: %v", list)
	}

	signIn := func(name string) {
		a.mMu.Lock()
		defer a.mMu.Unlock()
		a.signedInLocked(&managed.LoginResponse{Token: "new", Username: name})
	}
	signIn("anna")
	if svc.count() != 1 || a.mUserConfigTunnels[key] == "" {
		t.Error("signing in again ended the connection")
	}
	signIn("ben")
	eventually(t, "someone else's connection ends", func() bool { return svc.count() == 0 })
	if len(a.mUserConfigs) != 0 {
		t.Errorf("ben sees %v", a.mUserConfigs)
	}
}

// The person can disconnect what stayed up, although nobody is signed in.
func TestDisconnectAfterTheSignInRanOut(t *testing.T) {
	a, svc, srv := profileApp(t)
	key := shared(t, a, srv, "p1")
	if err := a.ConnectTunnel(key); err != nil {
		t.Fatal(err)
	}
	a.softLogout(a.mClient)
	if err := a.DisconnectTunnel(key); err != nil || svc.count() != 0 || len(shown(t, a)) != 0 {
		t.Errorf("%v, %d tunnels, list %v", err, svc.count(), shown(t, a))
	}
}
