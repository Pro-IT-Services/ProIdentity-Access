package remote

import (
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"wg-client/internal/managed"
	"wg-client/internal/secretstore"

	"proidentity/remote/papers"
	"proidentity/remote/terminal"
	"proidentity/remote/update"
)

func TestMain(m *testing.M) {
	// For try_test.go with the app itself: the system's store, but in the folder of that app.
	// Before anything else, or a key would land in the folder of whoever runs this.
	if folder := os.Getenv("PI_TRY"); folder != "" {
		os.Setenv("APPDATA", folder)
	} else {
		secretstore.UseMemory()
		phoneAsk, othersAsk = 20*time.Millisecond, 20*time.Millisecond
		update.Version = "0.9.9" // so nothing is loaded for Remote Desktop. See helper_test.go
	}
	os.Exit(m.Run())
}

func (a *app) devices(t testing.TB) []Device {
	t.Helper()
	list, err := a.Devices()
	if err != nil {
		t.Fatal(err)
	}
	return list.Devices
}

// idOf is what the page calls a device that it shows.
func (a *app) idOf(d *device) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, x := range a.list {
		if x.ID == d.ID {
			return id
		}
	}
	return "not shown"
}

func expect(t testing.TB, got Step, do, why string) {
	t.Helper()
	if got.Do != do || got.Why != why {
		t.Fatalf("%+v, expected %q %q", got, do, why)
	}
}

// From the first look at the server to the end of the shell.
func TestTerminal(t *testing.T) {
	s := newStandIn(t)
	s.add("SRV-WEB01", "web01", "Debian GNU/Linux 12 (bookworm)", true)
	s.add("SRV-OLD", "old", "", false)
	a := s.newApp(t, "anna")

	st, err := a.State()
	if err != nil || st.Show != "compare" || len(st.Code) != 19 || st.Server != "Example" {
		t.Fatal(st, err)
	}
	if _, err := a.Devices(); code(err) != codeUnknown || s.asked != 0 {
		t.Fatal("the app goes on before anybody has compared the server's code:", err)
	}
	if err := a.ServerCompared("0000-0000-0000-0000"); code(err) != codeOther {
		t.Fatal("remembered with another code:", err)
	}
	if err := a.ServerCompared(st.Code); err != nil {
		t.Fatal(err)
	}
	if st, err := a.State(); err != nil || st.Show != "ready" {
		t.Fatal(st, err)
	}

	list := a.devices(t)
	if len(list) != 2 || !list[0].OK || list[0].Name != "SRV-WEB01" || list[0].Group != "Servers" || !list[0].Terminal || list[0].System != "Debian GNU/Linux 12 (bookworm)" ||
		!list[0].Connected || list[1].System != "linux-amd64" || list[1].Connected {
		t.Fatalf("%+v", list)
	}
	web := list[0]

	id, err := a.Connect(web.ID, Login{User: "root", Cols: 100, Rows: 30})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Input(id, []byte("too early")); err == nil {
		t.Error("keys are accepted before the shell runs")
	}
	asks := a.Next(id)
	if asks.Do != doApprove || asks.Approve.Device != "SRV-WEB01" || asks.Approve.Username != "anna" || asks.Approve.Computer != "PC-1" || asks.Approve.Kind != "terminal" || asks.Approve.Phone != nil {
		t.Fatalf("%+v", asks)
	}
	expect(t, a.Next(id), doApproved, "")
	expect(t, a.Next(id), doPassword, "")
	if a.touches != 1 {
		t.Error("one connection needs", a.touches, "touches")
	}
	if err := a.Service.Password(id, password); err != nil {
		t.Fatal(err)
	}
	expect(t, a.Next(id), doReady, "")
	a.until(t, id, "# ")
	for _, x := range []struct{ keys, want string }{{"size\r", "100x30"}, {"čaute\r", "you: čaute"}} {
		if err := a.Input(id, []byte(x.keys)); err != nil {
			t.Fatal(err)
		}
		a.until(t, id, x.want)
	}
	if err := a.Resize(id, 132, 50); err != nil {
		t.Fatal(err)
	}
	if err := a.Input(id, []byte("size\r")); err != nil {
		t.Fatal(err)
	}
	a.until(t, id, "132x50")
	if err := a.Input(id, []byte("flood\r")); err != nil { // much more than the steps hold
		t.Fatal(err)
	}
	a.until(t, id, "line 100000 of many")
	if err := a.Input(id, make([]byte, maxInput+1)); code(err) != "too-long" {
		t.Error(err)
	}
	if err := a.Input(id, []byte("exit\r")); err != nil {
		t.Fatal(err)
	}
	for {
		if st := a.Next(id); st.Do != doOutput {
			if st.Do != doEnd || st.Why != terminal.WhyExit || st.Code != 7 {
				t.Fatalf("%+v", st)
			}
			break
		}
	}
	expect(t, a.Next(id), doEnd, terminal.WhyClosed)

	// The next one uses the same link and the same certificates.
	if id, err = a.Connect(web.ID, Login{User: "root"}); err != nil {
		t.Fatal(err)
	}
	expect(t, a.after(id), doPassword, "")
	if err := a.Service.Password(id, "wrong"); err != nil {
		t.Fatal(err)
	}
	expect(t, a.Next(id), doEnd, terminal.WhyLogin)
	if s.asked != 1 {
		t.Error("certificates asked for", s.asked, "times")
	}

	// The person gives up while the device waits for the password.
	if id, err = a.Connect(web.ID, Login{User: "root"}); err != nil {
		t.Fatal(err)
	}
	expect(t, a.after(id), doPassword, "")
	got := make(chan Step, 1)
	go func() { got <- a.Next(id) }()
	if err := a.Close(id); err != nil {
		t.Fatal(err)
	}
	if st := <-got; st.Do != doEnd || st.Why != terminal.WhyClosed {
		t.Errorf("%+v", st)
	}
	if err := a.Service.Password(id, password); err == nil {
		t.Error("a password for a session that has ended")
	}

	if id, err = a.Connect(list[1].ID, Login{User: "root"}); err != nil {
		t.Fatal(err)
	}
	expect(t, a.Next(id), doEnd, papers.CodeNotConnected)
}

// after skips the approval, which needs nothing from the person but the touch.
func (a *app) after(id string) Step {
	st := a.Next(id)
	for st.Do == doApprove || st.Do == doApproved {
		st = a.Next(id)
	}
	return st
}

func TestKeyFile(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer := must(ssh.NewSignerFromKey(private))
	d.ssh.Key, d.ssh.Password = signer.PublicKey(), ""
	folder := t.TempDir()
	write := func(name string, b []byte) string {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	open := write("open", pem.EncodeToMemory(must(ssh.MarshalPrivateKey(private, ""))))
	locked := write("locked", pem.EncodeToMemory(must(ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte("secret")))))
	putty := write("key.ppk", []byte("PuTTY-User-Key-File-3: ssh-ed25519\r\n"))
	other := write("notes.txt", []byte("nothing"))

	a := s.app(t, "anna")
	device := a.idOf(d)
	if _, err := a.Connect(device, Login{User: "root", KeyFile: open}); code(err) != codeKeyFile {
		t.Error("a file that the person hasn't chosen:", err)
	}
	for _, x := range []struct{ path, passphrase, want string }{
		{open, "", ""}, {locked, "", codePassphrase}, {locked, "wrong", codePassphrase}, {locked, "secret", ""}, {putty, "", codePuTTY}, {other, "", codeKeyFile},
	} {
		a.choose = x.path
		name, err := a.ChooseKeyFile()
		if err != nil || name != filepath.Base(x.path) {
			t.Fatal(name, err)
		}
		id, err := a.Connect(device, Login{User: "root", KeyFile: name, Passphrase: x.passphrase})
		if x.want != "" {
			if code(err) != x.want {
				t.Errorf("%s with %q: %v", name, x.passphrase, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		expect(t, a.after(id), doReady, "") // and never the question for a password
		a.until(t, id, "# ")
		if err := a.Close(id); err != nil {
			t.Error(err)
		}
	}
	// The device takes only keys: the app hears that a password won't do.
	id, err := a.Connect(device, Login{User: "root"})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, a.after(id), doEnd, terminal.WhyLoginKind)
}

// Normal servers, and people who have nothing to do with it.
func TestNothingToShow(t *testing.T) {
	s := newStandIn(t)
	a := s.newApp(t, "anna")
	on := s.Status
	for name, status := range map[string]papers.Status{
		"off":           {State: "off"},
		"no permission": {State: "on", ServerID: on.ServerID, Server: on.Server, Permissions: []string{papers.PermissionList}},
		"no keys":       {State: "on", Permissions: on.Permissions},
		"empty":         {},
	} {
		s.Status = status
		if st, err := a.State(); err != nil || st.Show != "" {
			t.Errorf("%s: %+v, %v", name, st, err)
		}
	}
	a.in.Client = managed.NewClient(s.URL+"/older", "token") // knows no such call
	if st, err := a.State(); err != nil || st.Show != "" {
		t.Errorf("older server: %+v, %v", st, err)
	}
	a.in.Client = managed.NewClient("http://127.0.0.1:1", "token")
	if st, err := a.State(); code(err) != codeServer {
		t.Errorf("server away: %+v, %v", st, err)
	}
	a.in.Client = nil
	if st, err := a.State(); err != nil || st.Show != "" {
		t.Errorf("signed out: %+v, %v", st, err)
	}
}

// Somebody still has a picture for the page when the session is over already. The end comes after it, and the app
// goes on.
func TestStepAfterEnd(t *testing.T) {
	a, x := newStandIn(t).app(t, "anna"), &session{}
	id := a.Service.start(x, func(*session) error { return &terminal.Ended{Why: terminal.WhyExit} })
	<-x.ended.Done()
	time.Sleep(50 * time.Millisecond)
	for range 100 {
		x.step(Step{Do: doOutput, Output: []byte("late")})
	}
	expect(t, a.last(id), doEnd, terminal.WhyExit)
}

// A hacked server, or a wrong one at the same address: the app stops, and nothing leads on.
func TestAnotherMainKey(t *testing.T) {
	s, other := newStandIn(t), newStandIn(t)
	s.add("SRV-WEB01", "web01", "", true)
	a := s.app(t, "anna")
	asked := s.asked
	real := s.Status

	stops := func(what string, want string) {
		t.Helper()
		a.SignedOut() // so that it needs new certificates
		st, err := a.State()
		if want == codeOther && (err != nil || st.Show != "changed") {
			t.Errorf("%s: %+v, %v", what, st, err)
		}
		if _, err := a.Devices(); code(err) != want {
			t.Errorf("%s: %v", what, err)
		}
		if err := a.ServerCompared(st.Code); err == nil {
			t.Errorf("%s: comparing the code again helps", what)
		}
		if s.asked != asked {
			t.Errorf("%s: the app has asked for certificates", what)
		}
	}
	s.Status.Server = &other.Server.Server
	stops("another main key", codeOther)
	s.Status = real
	s.Status.ServerID = papers.NewID()
	stops("another server ID", codeOther)
	s.Status = real
	s.Status.Server = &papers.Server{MainKey: real.MainKey, Papers: other.Status.Papers}
	stops("the known main key with foreign papers", codeServer)

	s.Status = real
	if a.devices(t); s.asked != asked+1 {
		t.Error("the real server doesn't work any more")
	}
}

// Somebody at the computer ends the connection while the person here still looks for the password: the app says it at once.
func TestEndsBeforeThePassword(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	a := s.app(t, "anna")
	id, err := a.Connect(a.idOf(d), Login{User: "root"})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, a.after(id), doPassword, "")
	s.mu.Lock()
	for _, x := range s.open {
		x.end(&terminal.Ended{Why: terminal.WhyEnded})
	}
	s.mu.Unlock()
	last := make(chan Step, 1)
	go func() { last <- a.Next(id) }()
	select {
	case st := <-last:
		expect(t, st, doEnd, terminal.WhyEnded)
	case <-time.After(5 * time.Second):
		t.Fatal("the app still waits for the password")
	}
	if err := a.Service.Password(id, password); err == nil {
		t.Error("the password goes to a connection that has ended")
	}
}

func TestSignedOut(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	a := s.app(t, "anna")
	id, err := a.Connect(a.idOf(d), Login{User: "root"})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, a.after(id), doPassword, "")
	if err := a.Service.Password(id, password); err != nil {
		t.Fatal(err)
	}
	expect(t, a.Next(id), doReady, "")
	x := a.session(id)
	a.SignedOut()
	<-x.ended.Done()
	expect(t, a.Next(id), doEnd, terminal.WhyClosed)

	// Somebody else signs in before the app has heard that the first one has gone.
	a.devices(t)
	first, asked := a.link, s.asked
	a.in.Client = managed.NewClient(s.URL, "other token")
	a.devices(t)
	if a.link == first || s.asked != asked+1 {
		t.Error("the next person uses the link of the one before")
	}
	a.in.Client = nil
	if _, err := a.Devices(); code(err) != codeSignedOut || a.link != nil {
		t.Error("a list without a sign-in:", err)
	}
}

// The link has broken since the last call, for example because the server has started again.
func TestBrokenLink(t *testing.T) {
	s := newStandIn(t)
	s.add("SRV-WEB01", "web01", "", true)
	a := s.app(t, "anna")
	a.link.conn.Close()
	if a.devices(t); s.asked != 1 {
		t.Error("certificates asked for", s.asked, "times")
	}
}

// The server takes back a certificate, for example because of a new password.
func TestRefused(t *testing.T) {
	s := newStandIn(t)
	s.add("SRV-WEB01", "web01", "", true)
	a := s.app(t, "anna")
	forget := func() {
		s.mu.Lock()
		clear(s.apps)
		s.mu.Unlock()
	}
	forget()
	if a.devices(t); s.asked != 2 {
		t.Error("certificates asked for", s.asked, "times")
	}
	forget()
	for range 3 { // the list asks every 5 seconds
		if _, err := a.Devices(); code(err) != papers.CodeNotAllowed || s.asked != 2 {
			t.Error("asked", s.asked, "times:", err)
		}
	}
	a.renewed, s.No = a.renewed.Add(-afterRefusal), true
	for range 3 {
		if _, err := a.Devices(); code(err) != papers.CodeNotAllowed || s.asked != 3 {
			t.Error("asked", s.asked, "times:", err)
		}
	}
	// Signing in again helps at once.
	s.No, a.in.Client = false, managed.NewClient(s.URL, "other token")
	if a.devices(t); s.asked != 4 {
		t.Error("certificates asked for", s.asked, "times")
	}
}

func TestMemory(t *testing.T) {
	s := newStandIn(t)
	a := s.app(t, "anna")
	path := a.memory.path()
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), `"`+address+`"`) {
		t.Fatal(string(b), err)
	}
	if err := a.memory.newerList(address, 5); err != nil {
		t.Fatal(err)
	}
	a.SignedOut()
	if _, err := a.Devices(); code(err) != codeOther { // the server shows number 1 again
		t.Error("an older list of working keys counts:", err)
	}

	if err := os.WriteFile(path, bytes.TrimSuffix(b, []byte("}")), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := a.State(); code(err) != codeMemory {
		t.Errorf("a broken file counts as an empty one: %+v, %v", st, err)
	}
	if err := a.ServerCompared("x"); code(err) != codeMemory {
		t.Error("a broken file is overwritten:", err)
	}
}

// After a power cut there is either the old file or the new one, never an empty one: it lies on the
// disk before it takes the place of the old one.
func TestPowerCut(t *testing.T) {
	s := newStandIn(t)
	a := s.app(t, "anna")
	before := must(os.ReadFile(a.memory.path()))
	var flushed []byte
	flush = func(f *os.File) error {
		flushed = must(os.ReadFile(f.Name()))
		if now := must(os.ReadFile(a.memory.path())); !bytes.Equal(now, before) {
			t.Error("the old file is gone before the new one is on the disk")
		}
		return f.Sync()
	}
	defer func() { flush = (*os.File).Sync }()
	if err := a.memory.newerList(address, 7); err != nil {
		t.Fatal(err)
	}
	if now := must(os.ReadFile(a.memory.path())); !bytes.Equal(flushed, now) || bytes.Equal(now, before) {
		t.Error("the new file isn't on the disk")
	}
	flush = func(*os.File) error { return errors.New("no disk") }
	before = must(os.ReadFile(a.memory.path()))
	if err := a.memory.newerList(address, 8); code(err) != codeMemory {
		t.Error(err)
	}
	if now := must(os.ReadFile(a.memory.path())); !bytes.Equal(now, before) {
		t.Error("the old file is gone, although the new one couldn't be written")
	}
}

func TestAppKey(t *testing.T) {
	a, err := appKey("https://vpn.example.com", "1")
	if err != nil {
		t.Fatal(err)
	}
	again, other, server := must(appKey("https://vpn.example.com", "1")), must(appKey("https://vpn.example.com", "2")), must(appKey("https://vpn.example.org", "1"))
	if !a.PQ.Equal(again.PQ) || a.PQ.Equal(other.PQ) || a.PQ.Equal(server.PQ) {
		t.Error("one key for each person on each server")
	}
	if _, err := appKey("https://vpn.example.com", ""); err == nil {
		t.Error("a key for nobody")
	}
}
