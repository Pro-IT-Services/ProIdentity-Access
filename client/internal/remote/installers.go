package remote

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"wg-client/internal/managed"

	"proidentity/remote/papers"
	"proidentity/remote/relsig"
	"proidentity/remote/scan"
	"proidentity/remote/text"
	"proidentity/remote/update"
)

// One installer for many computers, and the agent for this one (first-terminal.md, stage 11). Whatever comes from the server is
// checked here: the program by the signature of its release, and the server that it leads to by the main key that this app knows.

const (
	codeNotOurs   = "not-ours"      // the server gives out a program that we haven't released
	codeOldAgent  = "old-agent"     // it is older than the newest one that this app has seen, or than the oldest one that may still run
	codeInstall   = "install"       // Windows or macOS couldn't install it
	codeNoInstall = "install-ended" // the person has said no to the question of Windows or macOS
	codeOutside   = "outside"       // nobody out there reaches the address that this app uses
	loadAgent     = 10 * time.Minute
)

// Installer is one line of the page.
type Installer struct {
	ID        string `json:"id"`
	Group     string `json:"group"` // its name in the signed list. Empty: it is gone
	By        string `json:"by"`
	Until     int64  `json:"until"`
	Computers int    `json:"computers"`
	Used      int    `json:"used"`
	Stopped   bool   `json:"stopped"`
	Own       bool   `json:"own"`
	Outside   bool   `json:"outside"` // for computers outside the company's network
	Works     bool   `json:"works"`   // a further computer could come with it
}

// Lines are the ways to give it out. All of them carry the main key that this app knows.
type Lines struct {
	Version   string `json:"version"`
	Name      string `json:"name"` // of the installer for Windows
	Script    string `json:"script"`
	Arguments string `json:"arguments"`
	Unix      string `json:"unix"`
	LocalOnly bool   `json:"local_only"` // as in papers.InstallerFiles
	Scanner   string `json:"scanner"`    // Unix with one more word: the machine checks files for everybody
	Eset      string `json:"eset"`       // the same with the ESET that is there already. Empty: this program doesn't offer it (scan.EsetOffered)
}

func (s *Service) Installers() ([]Installer, error) {
	ctx := context.Background()
	r, err := s.rights(ctx)
	if err != nil {
		return nil, err
	}
	var got []papers.Installer
	if _, err := s.ask(ctx, "GET", "/v1/app/installers", nil, &got); err != nil {
		return nil, err
	}
	return s.showInstallers(r, got), nil
}

func (s *Service) showInstallers(r *rights, got []papers.Installer) []Installer {
	out := []Installer{}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, i := range got {
		x := Installer{ID: i.ID.String(), By: i.By, Until: i.Until, Computers: i.Computers, Used: i.Used, Stopped: i.Stopped, Own: i.Own, Outside: i.Outside}
		for _, g := range r.list.MachineGroups() {
			if g.ID == i.Group {
				x.Group = g.Name
			}
		}
		x.Works = !x.Stopped && x.Group != "" && time.Now().Unix() < x.Until && x.Used < x.Computers
		s.installers[x.ID] = i
		out = append(out, x)
	}
	return out
}

// Outside is how it stands with computers outside the company's network: what somebody has to do at the router, or on the server.
func (s *Service) Outside() (x papers.Outside, err error) {
	_, err = s.ask(context.Background(), "GET", "/v1/app/outside", nil, &x)
	return x, err
}

// LetOutside opens the port of the tunnel, for a computer that reaches the server only from outside (Device.Shut).
func (s *Service) LetOutside() error {
	_, err := s.ask(context.Background(), "POST", "/v1/app/outside", nil, nil)
	return err
}

// NewInstaller makes one for a group of the list. It lets nobody in, so it needs no touch. One for computers outside opens the port of the
// tunnel, if it isn't open yet.
func (s *Service) NewInstaller(group string, computers, days int, own, outside bool) (Installer, error) {
	ctx := context.Background()
	r, err := s.rights(ctx)
	if err != nil {
		return Installer{}, err
	}
	id, err := r.groupFor(nil, group, "")
	if err != nil {
		return Installer{}, err
	}
	n := papers.NewInstaller{Group: id, Computers: computers, Days: days, Own: own, Outside: outside, Address: r.address()}
	if err := n.Check(); err != nil {
		return Installer{}, problem(codeRequest, err)
	}
	if _, _, only, err := s.leads(r.SignIn, r.address()); err != nil {
		return Installer{}, err
	} else if only && outside { // out there nobody reaches a local address
		return Installer{}, problem(papers.CodeNeedsPermit, nil)
	}
	if err := papers.CheckOutside(r.address()); outside && err != nil {
		return Installer{}, problem(codeOutside, err)
	}
	var i papers.Installer
	if _, err := s.ask(ctx, "POST", "/v1/app/installers", n, &i); err != nil {
		return Installer{}, err
	}
	if i.Group != id || i.ID != papers.JoinID(i.Code) {
		return Installer{}, problem(codeServer, errors.New("this is another installer than the one that was asked for"))
	}
	return s.showInstallers(r, []papers.Installer{i})[0], nil
}

func (s *Service) StopInstaller(id string) error {
	in, ok := s.host.SignIn()
	if !ok {
		return problem(codeSignedOut, nil)
	}
	if err := s.memory.forgetInstaller(in.Address, id); err != nil {
		return err
	}
	_, err := s.ask(context.Background(), "POST", "/v1/app/installers/"+id+"/stop", nil, nil)
	return err
}

// shownInstaller is one that the page has shown, with the word and the lines for it.
func (s *Service) shownInstaller(ctx context.Context, id string) (SignIn, *relsig.AgentRelease, Lines, error) {
	fails := func(err error) (SignIn, *relsig.AgentRelease, Lines, error) { return SignIn{}, nil, Lines{}, err }
	s.mu.Lock()
	i, ok := s.installers[id]
	s.mu.Unlock()
	if !ok {
		return fails(problem(papers.CodeNotFound, nil))
	}
	r, err := s.rights(ctx)
	if err != nil {
		return fails(err)
	}
	address, at, only, err := s.leads(r.SignIn, r.address())
	if err == nil && i.Outside {
		address, at, err = r.address(), nil, s.mayGoTo(r.SignIn, r.address())
	}
	if err != nil {
		return fails(err)
	}
	release, err := s.released(ctx, r.SignIn)
	if err != nil {
		return fails(err)
	}
	var secret text.ID
	if !i.Outside { // from outside it proves nothing (prover), so nobody has to keep it safe
		if secret, err = s.memory.secretFor(r.Address, i); err != nil {
			return fails(err)
		}
	}
	l, err := linesFor(address, r.address(), i.Code, r.known.MainKey, i.Group, secret, at, release)
	l.LocalOnly = only
	return r.SignIn, release, l, err
}

// address is where the devices ask: as two people have signed it, or as this person has signed in.
func (r *rights) address() string {
	if a := r.list.Settings.Address; a != nil {
		return *a
	}
	return strings.TrimSuffix(r.Address, "/")
}

// linesFor gives all of them. A scanner needs no permit, so its line may lead to web, the domain, also when address is a local one.
func linesFor(address, web, code string, mainKey text.Pair, group, secret text.ID, at []netip.AddrPort, release *relsig.AgentRelease) (Lines, error) {
	script, ok := release.File("unix-setup")
	if !ok {
		return Lines{}, problem(codeNotOurs, errors.New("the release has no script"))
	}
	c, e1 := papers.LineCode(code, mainKey, group)
	if secret != (text.ID{}) {
		c = papers.WithSecret(c, secret)
	}
	c = papers.WithLocal(c, at)
	word, e2 := papers.Word(address, c)
	unix, e3 := papers.UnixLine(address, c, script.SHA256)
	scanner, e4 := papers.UnixLineScanner(web, c, script.SHA256, false)
	eset, e5 := papers.UnixLineScanner(web, c, script.SHA256, true)
	if !scan.EsetOffered() {
		eset = ""
	}
	if err := errors.Join(e1, e2, e3, e4, e5); err != nil {
		return Lines{}, problem(codeServer, err)
	}
	return Lines{Version: release.Version, Name: papers.MSIName(word), Script: papers.MSILine(word), Arguments: papers.MSIArguments(word), Unix: unix, Scanner: scanner, Eset: eset}, nil
}

func (s *Service) InstallerLines(id string) (Lines, error) {
	_, _, l, err := s.shownInstaller(context.Background(), id)
	return l, err
}

// SaveInstaller lets the person choose a folder, and puts the installer for Windows there under the name that carries the rest. It
// gives the path, or nothing if the person has cancelled. Nothing is there before it has been checked.
func (s *Service) SaveInstaller(id string) (string, error) {
	ctx := context.Background()
	in, release, l, err := s.shownInstaller(ctx, id)
	if err != nil {
		return "", err
	}
	path, err := s.host.SaveFile(l.Name)
	if err != nil || path == "" {
		return "", err
	}
	path = filepath.Join(filepath.Dir(path), l.Name) // under another name it wouldn't find its server
	f, err := os.CreateTemp(filepath.Dir(path), ".installer-*")
	if err != nil {
		return "", problem(codeNotSaved, err)
	}
	defer os.Remove(f.Name())
	err = s.loadAgent(ctx, in, release, "windows-amd64-setup", f)
	if e := f.Close(); err == nil && e != nil {
		err = problem(codeNotSaved, e)
	}
	if err == nil {
		if e := os.Rename(f.Name(), path); e != nil {
			err = problem(codeNotSaved, e)
		}
	}
	if err != nil {
		return "", err
	}
	return path, nil
}

// --- the released files ---------------------------------------------------------------------------

// releaseKeys is replaced in tests.
var releaseKeys = relsig.Builtin

// released is the agent that this server gives out for new computers, if we have released it. The app remembers the newest one that it has
// ever seen, and takes no older one: it may have a hole that is known since.
func (s *Service) released(ctx context.Context, in SignIn) (*relsig.AgentRelease, error) {
	res, err := s.loads(ctx, in, "/release", askTime)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var got papers.Released
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&got); err != nil {
		return nil, problem(codeServer, err)
	}
	r, err := s.genuine(got)
	if err != nil {
		return nil, err
	}
	if newest, err := s.memory.newestAgent(nil); err != nil {
		return nil, err
	} else if newest != nil && relsig.Newer(newest.Version, r.Version) {
		return nil, problem(codeOldAgent, nil)
	}
	return r, nil
}

func (s *Service) genuine(got papers.Released) (*relsig.AgentRelease, error) {
	r, err := releaseKeys().CheckAgent(got.Release, string(got.Signatures))
	if err != nil {
		return nil, problem(codeNotOurs, err)
	}
	newest, err := s.memory.newestAgent(&got)
	if err != nil {
		return nil, err
	}
	if newest != nil && relsig.Newer(newest.Oldest, r.Version) {
		return nil, problem(codeOldAgent, nil)
	}
	return r, nil
}

// loadAgent writes one of the released files to w. After an error whatever was written isn't it.
func (s *Service) loadAgent(ctx context.Context, in SignIn, release *relsig.AgentRelease, system string, w io.Writer) error {
	f, ok := release.File(system)
	if !ok {
		return problem(codeNotOurs, errors.New("the release has no file for this system"))
	}
	res, err := s.loads(ctx, in, "/program?system="+system, loadAgent)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if err := update.Copy(w, res.Body, f); err != nil {
		return problem(codeNotOurs, err)
	}
	return nil
}

// loads asks for something that everybody may load: over the link if there is one, and otherwise at the web address. What it gives has to be checked.
func (s *Service) loads(ctx context.Context, in SignIn, path string, within time.Duration) (*http.Response, error) {
	if h := s.overLink(in); h != nil {
		if res, err := opens(ctx, &http.Client{Timeout: within, Transport: h.Transport}, "http://control/v1/app"+path); err == nil {
			return res, nil
		}
	}
	return opens(ctx, &http.Client{Timeout: within, Transport: managed.Transport}, in.Client.BaseURL+"/api/v1/remote/agent"+path)
}

func opens(ctx context.Context, client *http.Client, url string) (*http.Response, error) {
	q, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, problem(codeServer, err)
	}
	res, err := client.Do(q)
	if err != nil {
		return nil, problem(codeServer, err)
	}
	if res.StatusCode != http.StatusOK {
		defer res.Body.Close()
		var e papers.Error
		_ = json.NewDecoder(io.LimitReader(res.Body, 4<<10)).Decode(&e)
		return nil, &Problem{cmp.Or(e.Code, codeServer), cmp.Or(e.Error, res.Status)}
	}
	return res, nil
}

// --- this computer --------------------------------------------------------------------------------

// Own is what the page shows to somebody who may add the own computer.
type Own struct {
	Server string `json:"server"`
	Code   string `json:"code"`  // of the server's main key
	Known  bool   `json:"known"` // this app knows the server. Otherwise the person compares the code first
}

// mayAdd says whether the company lets this person add this computer, and there is no agent on it yet.
func (s *Service) mayAdd(in SignIn) bool {
	if s.host.Installed == nil || s.host.Installed() {
		return false
	}
	var own papers.Own
	return s.asksAs(in, s.overLink(in), "/own", nil, &own) == nil
}

func (s *Service) askOwn() (in SignIn, own papers.Own, known *knownServer, err error) {
	in, ok := s.host.SignIn()
	if !ok {
		return in, own, nil, problem(codeSignedOut, nil)
	}
	if err := s.asksAs(in, s.overLink(in), "/own", nil, &own); err != nil {
		return in, own, nil, problem(papers.CodeNotFound, coded(err))
	}
	if known, err = s.memory.server(in.Address); err == nil && known != nil && known.MainKey != own.Server.MainKey {
		err = problem(codeOther, nil)
	}
	return in, own, known, err
}

func (s *Service) OwnComputer() (Own, error) {
	in, own, known, err := s.askOwn()
	if err != nil {
		return Own{}, err
	}
	code, err := mainKeyCode(own.Server.MainKey)
	if err != nil {
		return Own{}, problem(codeServer, err)
	}
	return Own{Server: strings.TrimPrefix(in.Address, "https://"), Code: code, Known: known != nil}, nil
}

// AddOwn puts the agent on this computer. code is the one of the server that the page has shown and, at a new address, the person has
// compared. Then Windows or macOS asks for an administrator, and two people let the computer in.
func (s *Service) AddOwn(code string) error {
	in, own, _, err := s.askOwn()
	if err != nil {
		return err
	}
	if now, err := mainKeyCode(own.Server.MainKey); err != nil || now != code {
		return problem(codeOther, errors.New("the server shows another main key now"))
	}
	permit, _ := judge(own.Server.MainKey, own.Server.Papers, own.Permit)
	address, at, _, err := leads(strings.TrimSuffix(in.Address, "/"), permit, own.Local)
	if err != nil {
		return err
	}
	ctx := context.Background()
	release, err := s.released(ctx, in)
	if err != nil {
		return err
	}
	lineCode, err := papers.LineCode(own.Code, own.Server.MainKey, own.Group)
	if err != nil {
		return problem(codeServer, err)
	}
	return s.host.Install(address, papers.WithLocal(lineCode, at), func(system string, w io.Writer) (relsig.AgentFile, error) {
		f, _ := release.File(system)
		return f, s.loadAgent(ctx, in, release, system, w)
	})
}

// Fetch loads a released file and checks it.
type Fetch func(system string, w io.Writer) (relsig.AgentFile, error)

// installed: whoever is asked by Windows or macOS may say no.
func installed(cancelled bool, err error) error {
	if cancelled {
		return problem(codeNoInstall, nil)
	}
	return problem(codeInstall, err)
}
