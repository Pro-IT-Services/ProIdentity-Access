package daemon

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wg-client/internal/ipc"
	"wg-client/internal/update"
	"wg-client/relsig"
)

// Updater downloads and installs client updates with the daemon's system
// rights, so users who can't install software can still update.
//
// Nothing the GUI sends is trusted: the GUI only names the management server.
// The daemon fetches the feed itself, verifies its signed texts with the release
// key compiled into this binary (package relsig), requires the version to be newer
// than the running one, downloads into a directory only SYSTEM/root can write,
// checks size and SHA-256, and only then hands the package to the OS installer.
type Updater struct {
	dir        string
	emit       func(ipc.Event)
	principals func() []ipc.Principal
	http       *http.Client

	// Replaceable in tests; production uses the platform implementations.
	keys        func() *relsig.Keys
	osVersion   func() (string, error)
	onServer    func() bool // on Windows Server
	now         func() time.Time
	prepare     func(dir string) error
	run         func(pkg *heldPackage, version, dir string, principals []ipc.Principal, onFail func(error)) error
	activeUsers func() []string
	openApp     func(userIDs []string)
	pause       time.Duration

	mu      sync.Mutex
	state   ipc.UpdateState
	busy    bool
	sources map[string]updateSource    // user ID -> management server their app gets updates from
	asked   map[string]string          // user ID -> management server their app has asked last
	offered *offer                     // the update on offer, nil if there's none
	release string                     // ID of the release key that counts
	snoozes map[string]snooze          // user ID -> "Later" choice
	opened  map[string]string          // user ID -> version the app was opened for (once per version per boot)
	seen    map[string]map[string]seen // user ID -> management server -> what it has offered
	logged  map[string]bool            // what logOnce has said

	saveMu sync.Mutex // one savePrefs at a time

	listMu  sync.Mutex
	list    string      // the newest list of keys, as in listFile
	damaged atomic.Bool // relsig.Keys.Damaged of that list
}

// offer is an update found on a management server.
type offer struct {
	url   string
	key   string // ID of the release key that signed it
	state ipc.UpdateState
}

// snooze is a user's "Later" for one version.
type snooze struct {
	Version string    `json:"version"`
	Until   time.Time `json:"until"`
}

// SnoozeDuration is how long "Later" hides a (non-mandatory) update.
const SnoozeDuration = 24 * time.Hour

// CheckInterval is how often the service looks for updates on its own.
const CheckInterval = 10 * time.Minute

// NewUpdater stores downloads under dir (created with system-only access).
func NewUpdater(dir string, emit func(ipc.Event), principals func() []ipc.Principal) *Updater {
	u := &Updater{
		dir:        dir,
		emit:       emit,
		principals: principals,
		http: &http.Client{
			Timeout:   15 * time.Minute,
			Transport: feeds{http.DefaultTransport.(*http.Transport).Clone(), atIP()},
			// Feed and package come from the user's own server only. Any other address
			// would learn who asks, and nothing would show that.
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				if !sameServer(req.URL, via[0].URL) {
					return errors.New("refusing a redirect to another server")
				}
				return nil
			},
		},
	}
	u.keys = relsig.Builtin
	u.osVersion, u.onServer = osVersion, onServer
	u.now = time.Now
	u.prepare = prepareUpdateDir
	u.run = runInstaller
	u.activeUsers = activeUserIDs
	u.openApp = relaunchApp
	u.pause = 3 * time.Second
	u.sources = map[string]updateSource{}
	u.asked = map[string]string{}
	u.snoozes = map[string]snooze{}
	u.opened = map[string]string{}
	u.seen = map[string]map[string]seen{}
	u.logged = map[string]bool{}
	u.loadPrefs()
	u.loadList()
	u.change(ipc.UpdateState{State: "idle"})
	return u
}

// UpdateStatus implements ipc.UpdateHandler.
func (u *Updater) UpdateStatus(p ipc.Principal) ipc.UpdateState {
	u.mu.Lock()
	defer u.mu.Unlock()
	st := u.state
	// The server in use may be another one than in sources: that needs a signed update.
	serverURL, ok := u.asked[p.UserID]
	if !ok {
		serverURL = u.sources[p.UserID].URL
	}
	st.OldInfo = u.oldInfo(p, serverURL)
	return st
}

// CheckUpdate implements ipc.UpdateHandler.
func (u *Updater) CheckUpdate(p ipc.Principal, serverURL string) (*ipc.UpdateState, error) {
	if !updatesSupported || u.installing() {
		st := u.UpdateStatus(p)
		return &st, nil
	}
	base, err := parseServerURL(serverURL)
	if err != nil {
		return nil, err
	}
	serverURL = base.String()
	u.mu.Lock()
	u.asked[p.UserID] = serverURL
	u.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	got, err := u.fetch(ctx, serverURL, p.UserID)
	if err != nil {
		return nil, err
	}
	// Background checks ask it from now on, once it has shown that it serves the
	// release key's updates.
	if !got.date.IsZero() {
		u.rememberSource(p, serverURL)
	}
	st := got.state()

	u.mu.Lock()
	old, news := u.oldInfo(p, serverURL), false
	switch {
	case u.busy: // since then: leave its progress alone
		st = u.state
	case u.keepOffer(st, serverURL):
		st = u.offered.state
	default:
		st, news = u.found(st, serverURL, got.key), true
	}
	u.mu.Unlock()
	if news {
		u.send(st, "")
	}
	st.OldInfo = old
	return &st, nil
}

// keepOffer reports whether the update on offer stays, although serverURL has st.
// If other users here have a server of their own, only a newer update replaces it,
// and only the periodic check, which asks all the servers, takes it back. Otherwise
// one user's server could hide it from the others. An offer of a key that was
// withdrawn since never stays. The caller holds u.mu.
func (u *Updater) keepOffer(st ipc.UpdateState, serverURL string) bool {
	if u.offered == nil || u.offered.key != u.release || (st.State == "available" && update.Newer(st.LatestVersion, u.offered.state.LatestVersion)) {
		return false
	}
	for _, s := range u.sources {
		if s.URL != serverURL {
			return true
		}
	}
	return false
}

// found makes st, the result of a check, the current state. serverURL is where an
// available update is, and key signed it. The caller holds u.mu, and sends what this
// returns.
func (u *Updater) found(st ipc.UpdateState, serverURL, key string) ipc.UpdateState {
	st = u.change(st)
	u.offered = nil
	if st.State == "available" {
		u.offered = &offer{serverURL, key, st}
	}
	return st
}

// InstallUpdate implements ipc.UpdateHandler. It returns once the download
// has started; progress is broadcast as update.state events.
func (u *Updater) InstallUpdate(p ipc.Principal, serverURL string) error {
	if !updatesSupported {
		return errors.New("automatic updates are not supported on this platform")
	}
	u.mu.Lock()
	if u.busy {
		u.mu.Unlock()
		return errors.New("an update is already in progress")
	}
	u.busy = true
	u.mu.Unlock()

	log.Printf("update: install requested by %s", p.Username)
	go func() {
		err := u.install(serverURL, p)
		u.mu.Lock()
		u.busy = false
		u.mu.Unlock()
		if err != nil {
			log.Printf("update: %v", err)
			// Everyone sees that it failed; which server it was, only who asked.
			failed := ipc.UpdateState{State: "failed", Error: publicError(err), LatestVersion: u.UpdateStatus(p).LatestVersion}
			st := u.set(failed)
			if detail := err.Error(); detail != st.Error && p.Valid() {
				st.Error = detail
				u.send(*st, p.UserID)
			}
		}
	}()
	return nil
}

func (u *Updater) install(serverURL string, requester ipc.Principal) (err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	got, err := u.fetch(ctx, serverURL, requester.UserID)
	if err != nil || !got.newer() {
		// What's on offer may come from another user's server. That's as good: the
		// release key signed it.
		u.mu.Lock()
		offered := u.offered
		u.mu.Unlock()
		if offered != nil && offered.url != serverURL {
			if other, oerr := u.fetch(ctx, offered.url, u.usersOf(offered.url)...); oerr == nil && other.newer() {
				got, err = other, nil
				// Which server that is, isn't for the requester to see either.
				defer func() {
					if err != nil {
						log.Printf("update: %v", err)
						err = errors.New(publicError(err))
					}
				}()
			}
		}
	}
	if err != nil {
		return err
	}
	if !got.newer() {
		return fmt.Errorf("the published update is not newer than the installed %s", update.Version)
	}
	m, base := got.chosen, got.state()

	if err := u.prepare(u.dir); err != nil {
		return fmt.Errorf("prepare update folder: %w", err)
	}
	cleanUpdateDir(u.dir)

	// A new folder for this package, so the path msiexec gets was never available
	// to anything else, whatever happened in the update folder before.
	stage, err := os.MkdirTemp(u.dir, stagePrefix)
	if err != nil {
		return fmt.Errorf("prepare update folder: %w", err)
	}
	final := filepath.Join(stage, m.File)
	if err := u.download(ctx, m.address, final, m, base); err != nil {
		os.RemoveAll(stage)
		return err
	}

	pkg, err := holdPackage(final, m.SHA256)
	if err != nil {
		os.RemoveAll(stage)
		return fmt.Errorf("update rejected: %w", err)
	}

	// Record whose app to reopen now: announcing "installing" makes the apps
	// quit, after which they are no longer connected.
	reopen := u.appUsers(requester)

	st := base
	st.State = "installing"
	u.set(st)
	log.Printf("update: installing %s %s", m.System, m.Version)

	// Give the GUIs a moment to quit before the installer replaces their files.
	time.Sleep(u.pause)
	err = u.run(pkg, m.Version, u.dir, reopen, func(err error) {
		// Called only if the installer failed while this daemon was still running.
		log.Printf("update: installer failed: %v", err)
		u.set(ipc.UpdateState{State: "failed", LatestVersion: m.Version, Error: "The installer failed. See the update log on this computer."})
		// The app quit for the install; bring it back.
		if info, ok := readRelaunchMarker(u.dir); ok {
			go u.openApp(info.UserIDs)
		}
	})
	if err != nil {
		pkg.release()
	}
	return err
}

// watchInstaller calls onFail when the file failed appears, or if nothing happens
// for the whole timeout: a successful install replaces this service long before.
// It ends quietly if the folder of the file goes, which is when another update has
// taken over.
func watchInstaller(failed string, every, timeout time.Duration, onFail func(error)) {
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(every) {
		if _, err := os.Stat(failed); err == nil {
			onFail(errors.New("it reported an error"))
			return
		}
		if _, err := os.Stat(filepath.Dir(failed)); err != nil {
			return
		}
	}
	onFail(fmt.Errorf("it didn't finish within %s", timeout))
}

// heldPackage is an installer that has passed every check. Where the platform
// can do that (Windows), file keeps it from being changed until it's released.
type heldPackage struct {
	path string
	file *os.File
}

func (p *heldPackage) release() {
	if p.file != nil {
		p.file.Close()
	}
}

// contactError is a failure while talking to a management server. Its details name
// the server, or this computer's address, which other users needn't know.
type contactError struct {
	doing string
	err   error
}

func (e *contactError) Error() string { return e.doing + ": " + e.err.Error() }
func (e *contactError) Unwrap() error { return e.err }

// publicError is the text of err for every user of this computer.
func publicError(err error) string {
	var contact *contactError
	if errors.As(err, &contact) {
		return "The update could not be downloaded: the connection to the server failed."
	}
	return err.Error()
}

// offering is one release of a feed that has passed every check but the download.
type offering struct {
	*relsig.Release
	address *url.URL
}

// published is what a management server has for this computer.
type published struct {
	chosen *offering       // the newest that runs on this system, nil if there's none
	tooNew *relsig.Release // the newest that needs a newer system, nil if there's none
	date   time.Time       // of the newest signed text, zero if there's none
	key    string          // ID of the release key that signed them
	unsure bool            // this system's version is unknown, so chosen may be too new for it
	server bool            // this is a Windows Server
}

func (p *published) newer() bool {
	return p.chosen != nil && update.Newer(p.chosen.Version, update.Version)
}

// state is what p means for the installed version.
func (p *published) state() ipc.UpdateState {
	switch {
	case p.newer():
		return ipc.UpdateState{State: "available", LatestVersion: p.chosen.Version, Mandatory: p.chosen.Mandatory, Notes: p.chosen.Notes}
	case p.tooNew != nil && update.Newer(p.tooNew.Version, update.Version):
		return ipc.UpdateState{State: "system_too_old", LatestVersion: p.tooNew.Version, NeedsSystem: systemName(runtime.GOOS, p.tooNew.MinOS, p.server)}
	case p.chosen != nil:
		return ipc.UpdateState{State: "up_to_date", LatestVersion: p.chosen.Version}
	}
	return ipc.UpdateState{State: "up_to_date"}
}

// windowsServers have the same numbers as Windows 10 and 11, but other names. Each has
// only one build.
var windowsServers = [][2]string{
	{"Windows Server 2016", "10.0.14393"}, {"Windows Server 2019", "10.0.17763"},
	{"Windows Server 2022", "10.0.20348"}, {"Windows Server 2025", "10.0.26100"},
}

// systemName returns what people call the system with this version. Windows 11 calls
// itself 10.0 like Windows 10, only its builds have higher numbers. The number itself is
// there if it isn't the first build of that Windows: "Windows 11 (26100)". On a server
// it's the first Windows Server that is new enough.
func systemName(system, version string, server bool) string {
	if system == "darwin" {
		return "macOS " + strings.TrimSuffix(version, ".0")
	}
	name, first := "Windows 10", "10.0.10240"
	if !relsig.Newer("10.0.22000", version) {
		name, first = "Windows 11", "10.0.22000"
	}
	if server {
		for _, s := range windowsServers {
			if name, first = s[0], s[1]; !relsig.Newer(version, first) {
				break
			}
		}
	}
	if relsig.Newer(version, first) {
		name += " (" + version[strings.LastIndex(version, ".")+1:] + ")"
	}
	return name
}

// fetch asks a management server for its releases, on behalf of these users. Nothing
// in the answer is believed, or shown to anyone, before its signature is checked:
// whoever answers may be anyone. An error means that it gave no valid answer.
func (u *Updater) fetch(ctx context.Context, serverURL string, users ...string) (*published, error) {
	base, err := parseServerURL(serverURL)
	if err != nil {
		return nil, err
	}
	endpoint := base.JoinPath("api", "v1", "client-updates", update.CurrentPlatform(), "latest")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ProIdentity-Access")
	res, err := u.http.Do(req)
	if err != nil {
		return nil, &contactError{"check for updates", err}
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return &published{}, nil
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("check for updates: server returned HTTP %d", res.StatusCode)
	}
	var feed update.Feed
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&feed); err != nil {
		return nil, &contactError{"read the update feed", err}
	}
	return u.choose(base, feed.Releases, users)
}

// choose checks each release by itself, so one that this program can't use doesn't
// hide the others, and returns the newest that runs on this system.
func (u *Updater) choose(server *url.URL, releases []json.RawMessage, users []string) (*published, error) {
	got := &published{server: u.onServer()}
	if len(releases) == 0 {
		return got, nil // a server before 0.7.40
	}
	entries := make([]relsig.Entry, min(len(releases), update.MaxReleases))
	problems := make([]error, len(entries))
	for i := range entries {
		problems[i] = json.Unmarshal(releases[i], &entries[i])
	}
	keys := u.takeLists(entries)
	got.key = releaseID(keys)
	system, err := u.osVersion()
	if err != nil {
		u.logOnce(fmt.Sprintf("update: this system's version is unknown, the installer has to check it: %v", err))
	}
	got.unsure = system == ""
	for i, e := range entries {
		if problems[i] != nil {
			continue
		}
		o, err := checkEntry(keys, server, e)
		if err != nil {
			problems[i] = err
			continue
		}
		if o.Date.After(got.date) {
			got.date = o.Date
		}
		if !got.unsure && relsig.Newer(o.MinOS, system) {
			if got.tooNew == nil || relsig.Newer(o.Version, got.tooNew.Version) {
				got.tooNew = o.Release
			}
		} else if got.chosen == nil || relsig.Newer(o.Version, got.chosen.Version) {
			got.chosen = o
		}
	}
	for i, err := range problems {
		if err != nil {
			u.logOnce(fmt.Sprintf("update: release %d of the feed left out: %v", i+1, err))
		}
	}
	if got.date.IsZero() {
		return nil, rejected(problems)
	}
	if u.wentBack(server.String(), users, got) {
		u.logOnce(fmt.Sprintf("update: the server offers %s, but had a newer one before: ignored", got.chosen.Version))
		got.chosen = nil
	}
	return got, nil
}

func checkEntry(keys *relsig.Keys, server *url.URL, e relsig.Entry) (*offering, error) {
	r, err := keys.Check(relsig.AppRelease, update.CurrentPlatform(), e.Text, e.Sigs)
	if err != nil {
		return nil, err
	}
	if want := map[string]string{"windows": ".msi", "darwin": ".pkg"}[runtime.GOOS]; want == "" || !strings.HasSuffix(strings.ToLower(r.File), want) {
		return nil, errors.New("the package does not match its system")
	}
	if r.Size > update.MaxPackageSize {
		return nil, errors.New("the package is too large")
	}
	address, err := packageURL(server, e.URL)
	if err != nil {
		return nil, err
	}
	return &offering{r, address}, nil
}

// rejected is the error if no release of a feed counts: the one that a person can do
// something about, otherwise that of the first release.
func rejected(problems []error) error {
	for _, known := range []struct {
		err  error
		text string
	}{{relsig.ErrDamagedList, ipc.UpdateKeysDamaged}, {relsig.ErrUnknownKey, ipc.UpdateUnknownKey}} {
		for _, err := range problems {
			if errors.Is(err, known.err) {
				return errors.New(known.text)
			}
		}
	}
	return fmt.Errorf("update rejected: %w", problems[0])
}

// listFile keeps the newest list of keys (relsig) in the updates folder.
const listFile = "release-keys.txt"

func (u *Updater) loadList() {
	keys := u.keys()
	defer u.useKeys(keys)
	data, err := os.ReadFile(filepath.Join(u.dir, listFile))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("update: read the list of keys: %v", err)
		}
		return
	}
	if err := keys.Restore(string(data)); err != nil {
		log.Printf("update: the kept list of keys doesn't count: %v", err)
		return
	}
	u.list = string(data)
}

// useKeys notes which release key counts now, and whether the list saying so is damaged.
func (u *Updater) useKeys(keys *relsig.Keys) {
	u.mu.Lock()
	u.release = releaseID(keys)
	u.mu.Unlock()
	u.damaged.Store(keys.Damaged())
}

func releaseID(keys *relsig.Keys) string {
	key, _ := keys.Current()
	return key.ID()
}

// takeLists returns the keys that count, after taking over a newer list of keys from
// any of the entries. The kept list is checked again every time.
func (u *Updater) takeLists(entries []relsig.Entry) *relsig.Keys {
	u.listMu.Lock()
	defer u.listMu.Unlock()
	keys := u.keys()
	if u.list != "" {
		if err := keys.Restore(u.list); err != nil {
			log.Printf("update: the kept list of keys doesn't count: %v", err)
		}
	}
	taken := false
	for _, e := range entries {
		if e.Sigs == "" {
			continue // not even an entry
		}
		took, err := keys.Take(e.Sigs)
		if err != nil {
			u.logOnce(fmt.Sprintf("update: a list of keys was ignored: %v", err))
		}
		taken = taken || took
	}
	u.useKeys(keys)
	if taken {
		u.list = keys.Kept()
		if err := u.writeFile(listFile, []byte(u.list)); err != nil {
			log.Printf("update: keep the list of keys: %v", err)
		}
	}
	return keys
}

// writeFile replaces a file in the updates folder in one step, so there is never
// half of one.
func (u *Updater) writeFile(name string, data []byte) error {
	if err := u.prepare(u.dir); err != nil {
		return err
	}
	path := filepath.Join(u.dir, name)
	if err := os.WriteFile(path+".new", data, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// logOnce logs what every check would say again.
func (u *Updater) logOnce(text string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.logged[text] {
		return
	}
	if len(u.logged) >= 100 {
		clear(u.logged)
	}
	u.logged[text] = true
	log.Print(text)
}

func (u *Updater) download(ctx context.Context, src *url.URL, final string, m *offering, base ipc.UpdateState) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ProIdentity-Access")
	res, err := u.http.Do(req)
	if err != nil {
		return &contactError{"download update", err}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("download update: server returned HTTP %d", res.StatusCode)
	}

	part := final + ".part"
	f, err := os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	var written int64
	lastPct := -1
	buf := make([]byte, 256<<10)
	body := io.LimitReader(res.Body, m.Size+1)
	for {
		n, rerr := body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				f.Close()
				os.Remove(part)
				return werr
			}
			h.Write(buf[:n])
			written += int64(n)
			if pct := int(written * 100 / m.Size); pct != lastPct && pct <= 100 {
				lastPct = pct
				st := base
				st.State = "downloading"
				st.Progress = pct
				u.set(st)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			f.Close()
			os.Remove(part)
			return &contactError{"download update", rerr}
		}
	}
	if err := f.Close(); err != nil {
		os.Remove(part)
		return err
	}
	if written != m.Size {
		os.Remove(part)
		return fmt.Errorf("update rejected: downloaded %d bytes, expected %d", written, m.Size)
	}
	if hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		os.Remove(part)
		return errors.New("update rejected: checksum does not match the signed text")
	}
	return os.Rename(part, final)
}

func (u *Updater) set(st ipc.UpdateState) *ipc.UpdateState {
	u.mu.Lock()
	st = u.change(st)
	u.mu.Unlock()
	u.send(st, "")
	return &st
}

// change makes st the current state. The caller holds u.mu.
func (u *Updater) change(st ipc.UpdateState) ipc.UpdateState {
	st.Supported = updatesSupported
	st.CurrentVersion = update.Version
	if u.damaged.Load() {
		st.Warning = ipc.UpdateKeysDamaged
	}
	u.state = st
	return st
}

// send tells the apps about st: those of one user, or all if only is empty.
func (u *Updater) send(st ipc.UpdateState, only string) {
	if u.emit == nil {
		return
	}
	if data, err := json.Marshal(st); err == nil {
		u.emit(ipc.Event{Type: ipc.EventUpdateState, Payload: data, Only: only})
	}
}

func parseServerURL(raw string) (*url.URL, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return nil, errors.New("no management server is configured")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return nil, errors.New("invalid server URL")
	}
	if !allowedScheme(u) {
		return nil, errors.New("server URL must use https")
	}
	u.RawQuery, u.Fragment = "", ""
	return u, nil
}

// feeds is the way to the servers. At an IP address a server mostly has a certificate that it has made itself, and only the person's app knows
// which one is right. There our signatures on feed and package decide alone, as they do everywhere else beside the certificate.
type feeds struct{ named, atIP *http.Transport }

func atIP() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	return t
}

func (f feeds) RoundTrip(r *http.Request) (*http.Response, error) {
	if net.ParseIP(r.URL.Hostname()) != nil {
		return f.atIP.RoundTrip(r)
	}
	return f.named.RoundTrip(r)
}

// packageURL accepts only a path on the server itself: one "/" at the start, no
// scheme and no host.
func packageURL(server *url.URL, ref string) (*url.URL, error) {
	r, err := url.Parse(ref)
	if err != nil || r.Scheme != "" || r.Host != "" || !strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, "//") {
		return nil, errors.New("the address of the package isn't a path on this server")
	}
	return server.ResolveReference(r), nil
}

// sameServer reports whether two addresses have the same scheme, host and port.
func sameServer(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		return map[string]string{"https": "443", "http": "80"}[strings.ToLower(u.Scheme)]
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

// devBuild is a binary built without a release version. Plain http, even to
// this machine, is for those only: any local program can listen on a port here.
var devBuild = update.Version == "0.0.0-dev"

// allowedScheme permits https, and in development plain http to this machine.
func allowedScheme(u *url.URL) bool {
	switch strings.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
		if !devBuild {
			return false
		}
		host := u.Hostname()
		if host == "localhost" {
			return true
		}
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	}
	return false
}

// stagePrefix names the folder each downloaded package gets.
const stagePrefix = "pkg-"

// cleanUpdateDir removes earlier downloads, keeping the relaunch marker.
func cleanUpdateDir(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Name() == relaunchMarker {
			continue
		}
		name := strings.ToLower(e.Name())
		if e.IsDir() && strings.HasPrefix(e.Name(), stagePrefix) {
			os.RemoveAll(filepath.Join(dir, e.Name()))
			continue
		}
		if strings.HasSuffix(name, ".msi") || strings.HasSuffix(name, ".pkg") ||
			strings.HasSuffix(name, ".part") || strings.HasSuffix(name, ".plist") {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// relaunchMarker records which users had the app open when an update started,
// so the new daemon can bring the app back after the upgrade.
const relaunchMarker = "relaunch.json"

type relaunchInfo struct {
	Version string   `json:"version"`
	UserIDs []string `json:"user_ids"`
	Started string   `json:"started"`
}

func writeRelaunchMarker(dir, version string, principals []ipc.Principal) {
	info := relaunchInfo{Version: version, Started: time.Now().UTC().Format(time.RFC3339)}
	for _, p := range principals {
		info.UserIDs = append(info.UserIDs, p.UserID)
	}
	data, _ := json.Marshal(info)
	if err := os.WriteFile(filepath.Join(dir, relaunchMarker), data, 0o600); err != nil {
		log.Printf("update: write relaunch marker: %v", err)
	}
}

func readRelaunchMarker(dir string) (*relaunchInfo, bool) {
	path := filepath.Join(dir, relaunchMarker)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	os.Remove(path)
	var info relaunchInfo
	if json.Unmarshal(data, &info) != nil {
		return nil, false
	}
	return &info, true
}

// ResumeAfterUpdate runs at daemon start: reports how the last update went
// and relaunches the app for users who had it open.
func (u *Updater) ResumeAfterUpdate() {
	info, ok := readRelaunchMarker(u.dir)
	if !ok {
		return
	}
	if info.Version == update.Version {
		log.Printf("update: now running %s", update.Version)
	} else {
		log.Printf("update: %s was not installed (still %s)", info.Version, update.Version)
		u.set(ipc.UpdateState{State: "failed", LatestVersion: info.Version,
			Error: "The last update did not complete. The previous version is still installed."})
	}
	users := info.UserIDs
	if len(users) == 0 {
		// Written by a version that captured the list too late (<= 0.7.3):
		// reopen the app for whoever is signed in.
		users = u.activeUsers()
	}
	go u.openApp(users)
}
