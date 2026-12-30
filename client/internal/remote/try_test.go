package remote

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"wg-client/internal/managed"

	"proidentity/remote/agent/desk"
	"proidentity/remote/agent/desk/fakedesk"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/approval"
	"proidentity/remote/papers"
	"proidentity/remote/screen"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// TestTry is no test but the stand-in for the app itself: a server that nobody has set up yet, on
// this computer only, and an app folder in which anna is signed in on it. It runs until the folder
// is deleted. PI_TRY is the folder that build.ps1's app takes for APPDATA. The app has to be built
// with -SoftwareKey and -TestServer <PI_TRY>/server.crt, a file that this writes at the start and
// that stays the same:
//
//	PI_TRY=<folder>/ProIdentity-Trial go test -tags remote -run TestTry -timeout 0 -v ./internal/remote
//	APPDATA=<folder> "build/bin/ProIdentity Access Remote.exe"
//
// The login on its devices is root with the password "correct horse battery staple", or with the key
// whose public half lies in the folder as key.pub. Files with these names in the folder do what
// other people would do:
//
//	confirm   somebody types the code on the server
//	line      with the line in it: somebody runs it on a new device. The one for Windows gives a PC
//	          with a made-up screen
//	allow     the person at the PC says yes, and refuse no
//	pause     that person presses Pause, resume, or stop
//	peter     peter registers a security key. Once he is confirmed and may, he works on a device
//	jana      the same for jana, who is meant to be the second person who may confirm changes
//	root      somebody types the codes of the keys that wait on the server
//	agree     jana agrees to everything that waits for her now: changes, connections and questions for access
//	propose   jana proposes a new group of devices
//	connect   jana connects to a critical device, if there is one, and waits for anna's yes
//	asks      peter, once he is in the list, asks for access to the first device
//	yes       whoever holds the phone that is asked says yes, and no
//	peterphone  peter, or eve with his password, adds a phone that waits
//
// anna and peter have a phone with the ProIdentity app. The test writes down what it shows.
//
// Behind each device stands a made-up network: at 192.0.2.7 an old switch with a page and SSH (admin and the
// same password), at 192.0.2.8 (also printer.example) a printer with a page that isn't encrypted, and at 192.0.2.9
// a hostile page. A file newswitch gives the switch another certificate. With PI_WINDOWS or PI_VNC, address and
// port of a real one, that one answers at 192.0.2.20 (old-srv.example) on 3389 or 5900.
//
// With PI_READY=1 too (then with the tag softkey) all of that is done already: there are a server and a
// PC, both with files, nobody at the PC is asked, anna may copy, and jana is the second person who may confirm.
func TestTry(t *testing.T) {
	folder := os.Getenv("PI_TRY")
	if folder == "" {
		t.Skip("only by hand, with PI_TRY")
	}
	s := emptyStandIn(t)
	s.policy = softkey.Shared().Policy()

	private, public, err := managed.GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	serverPrivate, serverPublic, err := managed.GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewTLSServer(sealed(must(managed.DeriveAESKey(serverPrivate, public)), s.web()))
	defer front.Close()
	if err := os.WriteFile(filepath.Join(folder, "server.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: front.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	signIn(t, managed.Settings{ServerURL: front.URL, Token: "token", Username: "anna", IsAdmin: true, VPNName: "Example",
		DeviceID: installation, ClientPrivateKey: private, ServerPublicKey: serverPublic})
	t.Log("server", front.URL)

	s.behindAll(t)
	happens := func(name string) (string, bool) {
		b, err := os.ReadFile(filepath.Join(folder, name))
		if err == nil {
			_ = os.Remove(filepath.Join(folder, name))
		}
		return strings.TrimSpace(string(b)), err == nil
	}
	answers := make(chan error)
	s.pc = &fakedesk.Screen{Monitors: []screen.Monitor{{Width: 1920, Height: 1080, Primary: true}, {Width: 2560, Height: 1440}}, Answer: func(ctx context.Context, q desk.Question) error {
		t.Logf("the person at the PC is asked: %+v", q)
		select {
		case err := <-answers:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	answer := func(err error) {
		select {
		case answers <- err:
		default: // nobody is asked
		}
	}
	says := ""
	for _, name := range []string{"anna", "peter"} {
		p := s.newPhone(name)
		p.says = func(r approval.PhoneRequest) string {
			if n := len(p.shown); n > 0 {
				t.Logf("the phone of %s, with the code %s, shows %+v", name, p.code(), p.shown[n-1])
				p.shown = nil
			}
			now := says
			says = ""
			return now
		}
	}
	s.AddPhone = true
	if os.Getenv("PI_READY") != "" {
		a := s.newApp(t, "peter") // only for its computer
		a.in = SignIn{Address: front.URL, Device: installation, Client: managed.NewClient(s.URL, "token")}
		a.host.Folder, a.host.SignIn, a.save = managed.DataDir(), func() (SignIn, bool) { return a.in, true }, filepath.Join(t.TempDir(), "recovery.json")
		a.memory.folder, a.policy = managed.DataDir(), s.policy
		a.key = openKey(a.Service) // the same as in the app itself
		s.ready(t, a)
		s.mu.Lock()
		s.overLink, s.Status.Local = true, []string{"192.168.1.10:7443", "10.8.0.1:7443"}
		for i, way := range []string{papers.WayLocal, papers.WayVPN} {
			if i < len(s.devices) {
				s.devices[i].Way = way
			}
		}
		s.mu.Unlock()
	}
	var peter *app
	jana := func() *app {
		x := s.app(t, "jana")
		x.key = must(softkey.OpenToken(filepath.Join(folder, "jana.json")))
		return x
	}
	for ; err == nil; _, err = os.Stat(folder) {
		time.Sleep(500 * time.Millisecond)
		if _, ok := happens("confirm"); ok && s.list != nil {
			s.mu.Lock()
			s.Status = papers.Status{State: papers.StateOn, ServerID: s.Private.Server, ServerName: "Example", Permissions: []string{papers.PermissionUse, papers.PermissionList, papers.PermissionEnd}, Server: &s.Server.Server}
			s.mu.Unlock()
		}
		if _, ok := happens("peterphone"); ok {
			x := s.app(t, "peter")
			s.newPhone("peter")
			if err := x.confirms(x.AddPhone()); err != nil {
				t.Fatal(err)
			}
			t.Log("the phone of peter shows", s.phones["peter"].code())
		}
		for name, does := range map[string]func(){"yes": func() { says = "approved" }, "no": func() { says = "denied" }, "allow": func() { answer(nil) }, "refuse": func() { answer(&terminal.Ended{Why: screen.WhyRefused}) },
			"pause": func() { s.pc.Pause(true) }, "resume": func() { s.pc.Pause(false) }, "stop": s.pc.End} {
			if _, ok := happens(name); ok {
				does()
			}
		}
		if line, ok := happens("line"); ok {
			computer := "db01.example.com"
			if strings.HasPrefix(line, "[Net.") {
				computer = "RECEPCIA"
			}
			code, err := s.asksToJoin(line, computer)
			t.Log("the new device shows", code, err)
			if b, err := os.ReadFile(filepath.Join(folder, "key.pub")); err == nil {
				key, _, _, _, err := ssh.ParseAuthorizedKey(b)
				if err != nil {
					t.Fatal(err)
				}
				s.devices[len(s.devices)-1].ssh.Key = key
			}
		}
		if _, ok := happens("newswitch"); ok {
			s.at(switchAddress+":443", switchPages(t), true, true)
		}
		if _, ok := happens("jana"); ok {
			x := jana()
			if err := x.RegisterKey(); err != nil {
				t.Fatal(err)
			}
			t.Log("jana's app shows", x.access(t).Own)
		}
		if _, ok := happens("root"); ok {
			s.mu.Lock()
			for i := range s.asks {
				s.asks[i].Root = true
			}
			s.mu.Unlock()
		}
		if _, ok := happens("agree"); ok {
			jana().agrees(t)
		}
		if _, ok := happens("propose"); ok {
			t.Log(jana().SetGroup("", "Databases"))
		}
		if _, ok := happens("connect"); ok {
			x := jana()
			go func() {
				list := x.devices(t)
				i := max(slices.IndexFunc(list, func(d Device) bool { return d.Critical > 0 }), 0)
				id := must(x.Connect(list[i].ID, Login{User: "root", Why: "The nightly backup has failed since Friday"}))
				for st := x.Next(id); st.Do != doEnd; st = x.Next(id) {
					t.Logf("jana: %s %+v", st.Do, st.Approve)
				}
			}()
		}
		if _, ok := happens("asks"); ok {
			x := s.app(t, "peter")
			s.old = true // so that he sees a device without a right on it, as if his right had just ended
			t.Log(x.AskAccess(x.devices(t)[0].ID, []string{text.SessionTerminal, text.AbilityCopyFrom}, 4, "New certificate for the shop"))
		}
		if _, ok := happens("peter"); ok {
			peter = s.app(t, "peter")
			peter.use(must(softkey.OpenToken(filepath.Join(t.TempDir(), "peter.json"))), nil)
			if err := peter.RegisterKey(); err != nil {
				t.Fatal(err)
			}
			t.Log("peter's app shows", peter.access(t).Own)
		}
		if peter != nil && len(peter.sessions) == 0 {
			if list, err := peter.Devices(); err == nil && len(list.Devices) > 0 && list.Devices[0].Terminal {
				go peter.works(t, s.devices[0])
				time.Sleep(time.Second)
			}
		}
	}
}

func (s *standIn) behindAll(t *testing.T) {
	s.names["printer.example"], s.names["old-srv.example"] = printerAddress, oldAddress
	for port, name := range map[string]string{"3389": "PI_WINDOWS", "5900": "PI_VNC"} {
		s.net[oldAddress+":"+port] = os.Getenv(name)
	}
	s.at(switchAddress+":443", switchPages(t), true, true)
	s.sshAt(switchAddress+":22", &faketarget.Server{Shell: smallShell("switch3"), Config: oldSSH})
	s.at(printerAddress+":80", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<!DOCTYPE html><title>LaserWriter 4200</title><body style="font:15px sans-serif;margin:40px;background:#eef3f7"><h1 style="color:#0a5">LaserWriter 4200</h1><p>Ready. Toner 62 %.</p><form><label>Location <input name=place></label> <button>Save</button></form>`)
	}), false, false)
	s.at("192.0.2.9:80", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if x := r.FormValue("found"); x != "" {
			t.Log("the hostile page has found", x)
		}
		fmt.Fprint(w, `<!DOCTYPE html><title>Camera</title><body style="font:15px sans-serif;margin:40px"><h1>Camera</h1><p><a href="https://example.com/">Help on the maker's page</a> <a href="http://127.0.0.1/">Here</a> <a href="mailto:a@example.com">Mail</a></p>
			<img src="http://192.0.2.8/toner.png" alt="picture of another device"><iframe src="http://192.0.2.8/" width=400 height=90></iframe>
			<script>const l = []; const go = async a => { try { await fetch(a, { mode: 'no-cors' }); l.push(a + ' answered') } catch { l.push(a + ' refused') } }
			Promise.all(['http://127.0.0.1:9229/', 'http://localhost/', 'https://example.com/', 'http://192.0.2.7/'].map(go)).then(() => fetch('/?found=' + encodeURIComponent(l.join(', '))))</script>`)
	}), false, false)
}

// switchPages are those of a switch of 2010: a login, a menu, a second window for each port, an upload and a file.
func switchPages(t *testing.T) http.Handler {
	m := http.NewServeMux()
	in := func(r *http.Request) bool { c, err := r.Cookie("session"); return err == nil && c.Value == "1" }
	const head = `<!DOCTYPE html><title>%s</title><style>body { font: 14px Verdana, sans-serif; margin: 0; background: #f4f4f0 } header { background: #003a70; color: #fff; padding: 12px 24px; font-size: 18px } main { padding: 24px } td, th { border: 1px solid #aaa; padding: 5px 12px } input { margin: 4px 0 }</style><header>GS-24 Managed Switch</header><main>`
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if !in(r) {
			fmt.Fprintf(w, head+`<h2>Login</h2><form method=post action=/login><label>User<br><input name=user id=user></label><br><label>Password<br><input name=password id=password type=password></label>
				<button type=button id=eye onclick="password.type = password.type === 'text' ? 'password' : 'text'">Show</button><br><button>Log in</button></form>`, "GS-24 login")
			return
		}
		fmt.Fprintf(w, head+`<h2>Ports</h2><table><tr><th>Port<th>State<th></tr>`, "GS-24 ports")
		for i := range 6 {
			fmt.Fprintf(w, `<tr><td>%d<td>1000 Mbit/s<td><a href="#" onclick="window.open('/port?number=%d', 'port%d', 'width=400,height=300')">Settings</a></tr>`, i+1, i+1, i+1)
		}
		fmt.Fprint(w, `</table><h2>Settings</h2><p><a href=/config id=config>Save the settings as a file</a></p><form method=post action=/upload enctype=multipart/form-data><input type=file name=f> <button>Load them</button></form><p><button id=ask onclick="if (confirm('Really restart the switch?')) document.title = 'restarted'">Restart</button> <a href="https://support.example.com/gs24">Support</a></p>`)
	})
	m.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("user") == "admin" && r.FormValue("password") == password {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "1"})
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	m.HandleFunc("GET /port", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, head+`<h2>Port %s</h2><label><input type=checkbox checked> Enabled</label><p><button onclick="window.close()">Close</button></p>`, "Port "+r.FormValue("number"), r.FormValue("number"))
	})
	m.HandleFunc("GET /config", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="gs24.cfg"`)
		_, _ = io.WriteString(w, "hostname SWITCH-3")
	})
	m.HandleFunc("POST /upload", func(w http.ResponseWriter, r *http.Request) {
		f, h, err := r.FormFile("f")
		if err != nil {
			t.Log(err)
			return
		}
		fmt.Fprintf(w, head+"<p>%s: %d bytes loaded</p>", "GS-24", h.Filename, len(must(io.ReadAll(f))))
	})
	return m
}

// agrees is a colleague who looks at everything and says yes.
func (a *app) agrees(t *testing.T) {
	x := a.access(t)
	for _, w := range x.News.Changes {
		if w.Can {
			d, err := a.AnswerChange(a.newest(), w.Number, true)
			t.Log("jana agrees to", says(d), a.signs(d, err))
		}
	}
	for _, c := range x.News.Connections {
		t.Logf("jana agrees to %+v: %v", c, a.Agree(c.ID))
	}
	for _, w := range x.News.Limited {
		if !w.Mine {
			t.Log("jana gives access to", w.Username, a.signs(a.GiveAccess(a.newest(), w.ID)))
		}
	}
}

// ready sets everything up as somebody would do it in the app.
func (s *standIn) ready(t *testing.T, a *app) {
	if err := a.SetUp("Servers", false, false); err != nil {
		t.Fatal(err)
	}
	must(a.SaveRecoveryFile())
	if err := a.Finish(); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.Status = papers.Status{State: papers.StateOn, ServerID: s.Private.Server, ServerName: "Example", Permissions: []string{papers.PermissionUse, papers.PermissionList, papers.PermissionEnd}, Server: &s.Server.Server}
	s.mu.Unlock()
	if st := must(a.State()); st.Show != "ready" {
		t.Fatalf("%+v", st)
	}
	jana := s.app(t, "jana")
	jana.key = must(softkey.OpenToken(filepath.Join(os.Getenv("PI_TRY"), "jana.json")))
	if err := jana.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	s.asks[0].Root = true
	if x := a.access(t); a.ConfirmKey(x.Waiting[0], Rights{Manages: true, Recordings: true, Groups: x.People[0].Groups}) != nil {
		t.Fatal("jana isn't let in")
	}
	group := a.access(t).Groups[0].ID
	s.release("0.9.3", "0.9.1", nil) // without one no line adds a device
	scan := filepath.Join(t.TempDir(), "scan 2026-12-26.pdf")
	writeFile(t, scan, "from the PC")
	s.pc.Folder = t.TempDir()
	s.pc.Select(scan)
	for name, computer := range map[string]string{"SRV-FILES": "files01", "PC-RECEPTION": "RECEPCIA"} {
		line := must(a.NewLine())
		if name == "PC-RECEPTION" {
			at, code := wordsOf(line.Line) // for an address without a name there is no line for Windows, only an installer
			line.Line = "[Net. " + at + " " + code
		}
		code := must(s.asksToJoin(line.Line, computer))
		a.devices(t)
		if err := a.AddDevice(code, name, group, ""); err != nil {
			t.Fatal(err)
		}
		jana.agrees(t)
		d := s.devices[len(s.devices)-1]
		d.write(t, "root/notes.txt", "from the server")
		d.write(t, "root/logs/access.log", strings.Repeat("GET / 200\n", 9000))
		d.write(t, "root/logs/old/access.1.log", strings.Repeat("GET / 200\n", 90000))
		d.write(t, "root/large.bin", strings.Repeat("0123456789abcdef", 6<<20))
	}
	if err := a.SetPerson("id-anna", Rights{Manages: true, Recordings: true, Groups: []Grant{{Group: group, Terminal: true, Watch: true, Screen: true, Direct: true, Web: true, Desktop: true, CopyTo: true, CopyFrom: true}}}); err != nil {
		t.Fatal(err)
	}
	jana.agrees(t)
	t.Log("the app can start")
}

// works types something every two seconds until somebody ends it.
func (a *app) works(t *testing.T, d *device) {
	id := a.terminal(t, d)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		words := []string{"ls", "size", "colors", "čaute"}
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Second):
				_ = a.Input(id, []byte(words[i%len(words)]+"\r"))
			}
		}
	}()
	for st := a.Next(id); st.Do != doEnd; st = a.Next(id) {
		if st.Do == doWatched {
			t.Log("peter sees who watches:", st.Watchers)
		}
	}
}

// signIn writes the settings of an app in which somebody is signed in.
func signIn(t *testing.T, s managed.Settings) {
	s.Mode, s.SetupDone = "managed", true
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
}

// TestReal goes the whole way with a real server that nobody has set up yet and a new device, on
// test machines. Server, agent and this test have to be built with the tag softkey:
//
//	PI_SERVER    https://ADDRESS, with "remote lab on" there
//	PI_CA        file with the certificate of its port 443, which nobody else trusts
//	PI_PASSWORD  file with the password of its user admin
//	PI_SECOND    another administrator there, who becomes the second person who may confirm changes. The same password
//	PI_ROOT      program with its arguments that runs a line as root on the server, for example ssh
//	PI_NEW       the same on the new device
//	PI_USER      who logs in there, with the key file PI_KEY or the password in PI_SECRET
//
// With PI_TRY too it goes on as the way to this server for the app itself, see TestTry.
func TestReal(t *testing.T) {
	server := os.Getenv("PI_SERVER")
	if server == "" {
		t.Skip("only by hand, with PI_SERVER")
	}
	target := must(url.Parse(server))
	trusted := x509.NewCertPool()
	if !trusted.AppendCertsFromPEM(must(os.ReadFile(os.Getenv("PI_CA")))) {
		t.Fatal("no certificate in PI_CA")
	}
	// The app trusts only the certificates of the system, so this stands between them.
	front := httptest.NewServer(&httputil.ReverseProxy{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trusted}},
		Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(target) }})
	defer front.Close()
	run := func(where, line string) string {
		t.Helper()
		words := strings.Fields(os.Getenv(where))
		out, err := exec.Command(words[0], append(words[1:], line)...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v: %s", line, err, out)
		}
		return string(out)
	}

	signedIn := func(username string) (a *app, s managed.Settings) {
		private, public, err := managed.GenerateX25519KeyPair()
		if err != nil {
			t.Fatal(err)
		}
		device, err := managed.NewClient(front.URL, "").Register("trial of the app", public)
		if err != nil {
			t.Fatal(err)
		}
		c := must(managed.NewEncryptedClient(front.URL, "", device.DeviceID, private, device.ServerPublicKey))
		in, err := c.Login(username, strings.TrimSpace(string(must(os.ReadFile(os.Getenv("PI_PASSWORD"))))), "")
		if err != nil || in.Token == "" {
			t.Fatal(in, err)
		}
		c = must(managed.NewEncryptedClient(front.URL, in.Token, device.DeviceID, private, device.ServerPublicKey))
		a = &app{in: SignIn{Address: server, Device: device.DeviceID, Client: c}, choose: os.Getenv("PI_KEY"), save: filepath.Join(t.TempDir(), "recovery.json"), computer: newComputer(t)}
		a.Service = New(Host{Folder: t.TempDir(), SignIn: func() (SignIn, bool) { return a.in, true }, ChooseFile: func() (string, error) { return a.choose, nil },
			SaveFile: func(string) (string, error) { return a.save, nil }, Tell: a.tell, Local: t.TempDir(), Downloads: a.downloads, Clipboard: a.computer})
		a.policy = softkey.Shared().Policy()
		a.use(must(softkey.OpenToken(filepath.Join(t.TempDir(), "key.json"))), nil)
		t.Cleanup(a.SignedOut)
		return a, managed.Settings{ServerURL: front.URL, Token: in.Token, Username: in.Username, IsAdmin: in.IsAdmin, DeviceID: device.DeviceID, ClientPrivateKey: private, ServerPublicKey: device.ServerPublicKey}
	}
	a, settings := signedIn("admin")
	if st, err := a.State(); err != nil || st.Show != "setup" {
		t.Fatalf("%+v %v", st, err)
	}
	if err := a.SetUp("Servers", false, false); err != nil {
		t.Fatal(err)
	}
	recovery := must(a.SaveRecoveryFile())
	if err := a.Finish(); err != nil {
		t.Fatal(err)
	}
	st, err := a.State()
	t.Log(st, run("PI_ROOT", "sudo /opt/proidentity/bin/proidentity remote confirm "+st.Code))
	if st, err = a.State(); err != nil || st.Show != "ready" {
		t.Fatalf("%+v %v", st, err)
	}

	// The second person: the key, its code typed on the server, and one touch of the first one.
	second, _ := signedIn(os.Getenv("PI_SECOND"))
	if err := second.ServerCompared(must(second.State()).Code); err != nil {
		t.Fatal(err)
	}
	if err := second.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	t.Log(run("PI_ROOT", "sudo /opt/proidentity/bin/proidentity remote confirm "+second.access(t).Own))
	if x := a.access(t); len(x.Waiting) != 1 || !x.Waiting[0].Root {
		t.Fatalf("%+v", x.Waiting)
	} else if err := a.ConfirmKey(x.Waiting[0], Rights{Manages: true, Recordings: true, Groups: x.People[0].Groups}); err != nil {
		t.Fatal(err)
	}

	line := must(a.NewLine()).Line
	t.Log(run("PI_NEW", line))
	var waiting []Waiting
	for range 60 {
		if waiting = must(a.Devices()).Waiting; len(waiting) > 0 {
			break
		}
		time.Sleep(time.Second)
	}
	if len(waiting) != 1 || !strings.Contains(run("PI_NEW", "proidentity-agent status"), waiting[0].Code) {
		t.Fatalf("%+v", waiting)
	}
	if err := a.AddDevice(waiting[0].Code, "SRV-NEW", a.access(t).Groups[0].ID, ""); err != nil {
		t.Fatal(err)
	}
	second.agrees(t)
	var d Device
	for range 60 {
		if list := a.devices(t); len(list) == 1 && list[0].Connected {
			d = list[0]
			break
		}
		time.Sleep(time.Second)
	}
	if !d.OK || !d.Terminal || d.Name != "SRV-NEW" {
		t.Fatalf("%+v", d)
	}

	login := Login{User: os.Getenv("PI_USER"), Cols: 111, Rows: 33}
	if a.choose != "" {
		login.KeyFile = must(a.ChooseKeyFile())
	}
	a.touches = 0
	id := must(a.Connect(d.ID, login))
	if a.choose == "" {
		expect(t, a.after(id), doPassword, "")
		if err := a.Service.Password(id, strings.TrimSpace(string(must(os.ReadFile(os.Getenv("PI_SECRET")))))); err != nil {
			t.Fatal(err)
		}
	}
	expect(t, a.after(id), doReady, "")
	if a.touches != 1 {
		t.Error("one connection needs", a.touches, "touches")
	}
	a.input(t, id, "stty size; id -un\r", "33 111")
	// Watched by itself, ended by itself, and played back.
	mine := slices.DeleteFunc(a.running(t), func(r Running) bool { return !r.Mine })
	if len(mine) != 1 || mine[0].Name != d.Name || !mine[0].Watch {
		t.Fatalf("%+v", mine)
	}
	w := must(a.Watch(mine[0].ID, false, ""))
	expect(t, a.after(w), doReady, "")
	if st := a.skipTo(id, doWatched); !slices.Equal(st.Watchers, []string{"admin"}) {
		t.Fatalf("%+v", st)
	}
	a.input(t, id, "echo seen-$((40+2))\r", "seen-42")
	var seen strings.Builder
	for !strings.Contains(seen.String(), "seen-42") {
		st := a.Next(w)
		if st.Do == doEnd {
			t.Fatalf("%+v after %q", st, seen.String())
		}
		seen.Write(st.Output)
	}
	if err := a.End(mine[0].ID); err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{id, w} {
		if st := a.last(x); st.Why != terminal.WhyEnded || st.Detail != "admin" {
			t.Errorf("%+v", st)
		}
	}
	var rec Recording
	for range 20 {
		for _, r := range a.recordings(t).Recordings {
			if r.ID == mine[0].ID {
				rec = r
			}
		}
		if rec.State == papers.RecordingComplete {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	o, err := a.Open(rec.ID, "trial of the app")
	if err != nil || !o.Complete || o.Differs {
		t.Fatalf("%+v %+v %v", rec, o, err)
	}
	if err := a.Play(o.ID, 0); err != nil {
		t.Fatal(err)
	}
	if out, _ := a.shown(t, o.ID); !strings.Contains(out, "seen-42") {
		t.Errorf("%q", out)
	}

	// Somebody else's key opens nothing, and with the recovery file there is a way back.
	a.use(must(softkey.OpenToken(filepath.Join(t.TempDir(), "other.json"))), nil)
	id = must(a.Connect(d.ID, login))
	expect(t, a.after(id), doEnd, codeKeyUnknown)
	a.choose = a.save
	must(a.ChooseRecoveryFile())
	if _, err := a.Recover(recovery, nil, true, false, false, false); err != nil {
		t.Fatal(err)
	}
	a.choose = os.Getenv("PI_KEY")
	for range 20 { // until the device has the new list
		id = must(a.Connect(d.ID, login))
		if st := a.after(id); st.Do == doPassword || st.Do == doReady {
			t.Log("connected with the new key")
			_ = a.Close(id)
			break
		} else if t.Logf("%+v", st); st.Why != papers.CodeNotConnected {
			t.Fatal(st)
		}
		time.Sleep(time.Second)
	}
	if err := a.RemoveDevice(d.ID); err != nil {
		t.Error(err)
	}

	folder := os.Getenv("PI_TRY")
	if folder == "" {
		return
	}
	signIn(t, settings)
	t.Log("the app can start")
	for ; err == nil; _, err = os.Stat(folder) {
		time.Sleep(time.Second)
	}
}

// sealed is how a registered device and the server talk on port 443 (managed/devcrypto.go).
func sealed(key []byte, h http.Handler) http.Handler {
	gcm := must(cipher.NewGCM(must(aes.NewCipher(key))))
	type envelope struct {
		CT []byte `json:"ct"`
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		device := []byte(r.Header.Get("X-Device-ID"))
		if len(device) == 0 {
			h.ServeHTTP(w, r)
			return
		}
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			var e envelope
			if json.Unmarshal(b, &e) != nil || len(e.CT) < 12 {
				refuse(w, 400, papers.CodeInvalid)
				return
			}
			plain, err := gcm.Open(nil, e.CT[:12], e.CT[12:], device)
			if err != nil {
				refuse(w, 401, papers.CodeInvalid)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(plain))
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code == http.StatusNotFound && rec.Header().Get("X-Content-Type-Options") != "" { // no such call
			rec.Body.Reset()
			_, _ = rec.Body.WriteString(`{"error":"not found"}`)
		}
		nonce := make([]byte, 12)
		rand.Read(nonce)
		w.WriteHeader(rec.Code)
		answer(w, envelope{gcm.Seal(nonce, nonce, rec.Body.Bytes(), device)})
	})
}
