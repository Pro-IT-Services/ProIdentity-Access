//go:build linux

package remote

import (
	"cmp"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// One installer for many computers. It lets nobody in: whoever comes with it waits until two people have added it in the app.

const (
	fileInstallers = "installers"
	mostInstallers = 50   // that can be used now
	keepInstallers = 1000 // with those that have ended: a computer that has lost its keys comes back with its old one
)

// installers is that file.
type installers struct {
	List []groupInstaller `json:"list"`
	// Address is where the panel was opened when somebody last changed something there. The lines need one that works.
	Address string `json:"address"`
}

type groupInstaller struct {
	papers.Installer
	Seen []text.Hash `json:"seen,omitempty"` // keys hashes of the computers that have come with it
}

func (x *installers) load(folder string) { load(folder, fileInstallers, x) }

func (i groupInstaller) runs(now int64) bool { return !i.Stopped && now < i.Until }

// takes says what a computer hears that comes with it. One that has been here already takes no further place.
func (i groupInstaller) takes(q text.QuestionJoin, now int64) string {
	x := i.Installer
	if x.Used = len(i.Seen); slices.Contains(i.Seen, q.Keys) {
		x.Used = 0
	}
	return x.Takes(q, now)
}

// remember notes the address in the browser of somebody who has just changed something in the panel. The caller doesn't hold c.mu.
func (x *installers) remember(c *Control, r *http.Request) {
	address := r.Header.Get("Origin")
	c.mu.Lock()
	defer c.mu.Unlock()
	if papers.CheckAddress(address) != nil || address == x.Address {
		return
	}
	x.Address = address
	if err := c.store(fileInstallers, x); err != nil {
		log.Printf("ERROR: remote management: %v", err)
	}
}

// address is where devices find this server. If two people have signed another one, that counts. The caller holds c.mu.
func (c *Control) address(r *http.Request) string {
	if a := c.list.Settings.Address; a != nil {
		return *a
	}
	return cmp.Or(c.installers.Address, "https://"+r.Host)
}

func (c *Control) newInstaller(n papers.NewInstaller, by store.Event) (papers.Installer, error) {
	if err := n.Check(); err != nil {
		return papers.Installer{}, invalid("%v", err)
	}
	if n.Outside {
		if err := c.opens(n.Address, by); err != nil {
			return papers.Installer{}, err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return papers.Installer{}, &refusal{http.StatusNotFound, papers.CodeOff, errOff.Error()}
	}
	group := c.groupName(n.Group)
	if group == "" {
		return papers.Installer{}, invalid("there is no such group")
	}
	now := time.Now()
	running := 0
	for _, i := range c.installers.List {
		if i.runs(now.Unix()) {
			running++
		}
	}
	if running >= mostInstallers {
		return papers.Installer{}, &refusal{http.StatusTooManyRequests, papers.CodeLimit, "there are too many installers already. Stop some that nobody needs"}
	}
	i := papers.Installer{Code: papers.NewJoinCode(), Group: n.Group, By: by.Username, Made: now.Unix(), Until: now.Add(time.Duration(n.Days) * 24 * time.Hour).Unix(), Computers: n.Computers, Own: n.Own, Outside: n.Outside}
	i.ID = papers.JoinID(i.Code)
	next := c.installers
	next.List = append(slices.Clone(next.List), groupInstaller{Installer: i})
	next.List = next.List[max(0, len(next.List)-keepInstallers):]
	if err := c.store(fileInstallers, next); err != nil {
		return papers.Installer{}, err
	}
	c.installers = next
	by.Kind, by.Detail = installerMade, "installer for the group "+strings.TrimSpace(group)+", for "+several(n.Computers, "computer")+" and "+several(n.Days, "day")
	if n.Outside {
		by.Detail += ", outside the company's network"
	}
	if n.Own {
		by.Detail += ". People may add their own computer with it"
	}
	c.note(by)
	i.GroupName = group
	return i, nil
}

// listInstallers are those that can be used, and those that have ended in the last 90 days, the newest first.
func (c *Control) listInstallers() []papers.Installer {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := []papers.Installer{}
	for _, i := range slices.Backward(c.installers.List) {
		if c.on() && time.Since(time.Unix(i.Until, 0)) < papers.LongestDays*24*time.Hour {
			x := i.Installer
			x.Used, x.GroupName = len(i.Seen), c.groupName(i.Group)
			list = append(list, x)
		}
	}
	return list
}

func (c *Control) stopInstaller(id string, by store.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	next := c.installers
	next.List = slices.Clone(next.List)
	n := slices.IndexFunc(next.List, func(i groupInstaller) bool { return i.ID.String() == id })
	if n < 0 {
		return &refusal{http.StatusNotFound, papers.CodeNotFound, "there is no such installer"}
	}
	if next.List[n].Stopped {
		return nil
	}
	next.List[n].Stopped = true
	if err := c.store(fileInstallers, next); err != nil {
		return err
	}
	c.installers = next
	by.Kind, by.Detail = installerStopped, "installer for the group "+c.groupName(next.List[n].Group)
	c.note(by)
	return nil
}

// came notes that a computer has asked with an installer. The caller holds c.mu.
func (c *Control) came(n int, keys text.Hash) error {
	if slices.Contains(c.installers.List[n].Seen, keys) {
		return nil
	}
	next := c.installers
	next.List = slices.Clone(next.List)
	next.List[n].Seen = append(slices.Clip(next.List[n].Seen), keys)
	if err := c.store(fileInstallers, next); err != nil {
		return err
	}
	c.installers = next
	return nil
}

// left gives the place back of one that goes while it waits. The caller holds c.mu.
func (c *Control) left(keys text.Hash) error {
	next := c.installers
	next.List = slices.Clone(next.List)
	found := false
	for n, i := range next.List {
		if at := slices.Index(i.Seen, keys); at >= 0 {
			next.List[n].Seen, found = slices.Delete(slices.Clone(i.Seen), at, at+1), true
		}
	}
	if !found {
		return nil
	}
	if err := c.store(fileInstallers, next); err != nil {
		return err
	}
	c.installers = next
	return nil
}

// --- for the app --------------------------------------------------------------------------------

func (c *Control) appInstallers(w http.ResponseWriter, _ *http.Request, _ app, _ person) {
	reply(w, c.listInstallers())
}

func (c *Control) appNewInstaller(w http.ResponseWriter, r *http.Request, a app, p person) {
	var n papers.NewInstaller
	if !body(w, r, &n) {
		return
	}
	i, err := c.newInstaller(n, store.Event{Person: a.Person, Username: p.Username, Computer: p.Computer})
	if err != nil {
		refuseWith(w, err)
		return
	}
	reply(w, i)
}

func (c *Control) appStopInstaller(w http.ResponseWriter, r *http.Request, a app, p person) {
	if err := c.stopInstaller(r.PathValue("id"), store.Event{Person: a.Person, Username: p.Username, Computer: p.Computer}); err != nil {
		refuseWith(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// own is for everybody who is signed in to the app on a registered computer: the newest installer with which people may add their own one.
func (c *Control) own(w http.ResponseWriter, _ *http.Request, who remotehook.Caller) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().Unix()
	for _, i := range slices.Backward(c.installers.List) {
		if c.on() && who.SignedInOn != "" && i.Own && i.runs(now) && len(i.Seen) < i.Computers && c.agents.pack != nil {
			reply(w, papers.Own{Code: i.Code, Group: i.Group, Server: c.keys.server, Permit: c.permit.Signed, Local: c.local()})
			return
		}
	}
	refuse(w, http.StatusNotFound, papers.CodeNotFound, errors.New("people can't add their own computer here"))
}

// --- for the panel ------------------------------------------------------------------------------

// files are the ready lines. They need the address, so they are made anew each time. The caller holds c.mu.
func (c *Control) files(i papers.Installer, address string) (*papers.InstallerFiles, error) {
	script, ok := c.agents.file("unix-setup")
	if !ok {
		return nil, errNoAgents
	}
	var at []netip.AddrPort
	only, err := false, c.mayGoTo(address)
	if !i.Outside { // out there nobody reaches a local one
		address, at, only, err = c.leads(address)
	}
	if err != nil {
		return nil, err
	}
	code, err := papers.LineCode(i.Code, c.keys.server.MainKey, i.Group)
	if err != nil {
		return nil, err
	}
	code = papers.WithLocal(code, at)
	word, err := papers.Word(address, code)
	if err != nil {
		return nil, err
	}
	unix, err := papers.UnixLine(address, code, script.SHA256)
	return &papers.InstallerFiles{Name: papers.MSIName(word), Line: papers.MSILine(word), Arguments: papers.MSIArguments(word), Unix: unix, LocalOnly: only}, err
}

func (c *Control) panelInstallers(w http.ResponseWriter, r *http.Request, _ remotehook.Caller) {
	list := c.listInstallers()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		refuse(w, http.StatusNotFound, papers.CodeOff, errOff)
		return
	}
	for n, i := range list {
		if !i.Stopped && time.Now().Unix() < i.Until {
			list[n].Files, _ = c.files(i, c.address(r)) // without the agents, the page says why (Updates.Trouble)
		}
		list[n].Code = "" // it stands in Files, and nobody has to read it out
	}
	reply(w, list)
}

func (c *Control) panelNewInstaller(w http.ResponseWriter, r *http.Request, who remotehook.Caller) {
	var n papers.NewInstaller
	if !body(w, r, &n) {
		return
	}
	c.installers.remember(c, r)
	if err := func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.on() { // newInstaller says it
			return nil
		}
		n.Address = c.address(r)
		if _, _, only, err := c.leads(n.Address); err != nil || only && n.Outside {
			return c.mayGoTo(n.Address)
		}
		if err := papers.CheckOutside(n.Address); n.Outside && err != nil {
			return notReady(strings.TrimPrefix(err.Error(), "papers: "))
		}
		return nil
	}(); err != nil {
		refuseWith(w, err)
		return
	}
	i, err := c.newInstaller(n, store.Event{Person: who.Person, Username: who.Username})
	if err == nil {
		c.mu.Lock()
		i.Files, _ = c.files(i, c.address(r))
		i.Code = ""
		c.mu.Unlock()
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	reply(w, i)
}

func (c *Control) panelStopInstaller(w http.ResponseWriter, r *http.Request, who remotehook.Caller) {
	if err := c.stopInstaller(chi.URLParam(r, "id"), store.Event{Person: who.Person, Username: who.Username}); err != nil {
		refuseWith(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// panelWindows gives the installer for Windows under the name that carries the rest.
func (c *Control) panelWindows(w http.ResponseWriter, r *http.Request, _ remotehook.Caller) {
	c.mu.Lock()
	n := slices.IndexFunc(c.installers.List, func(i groupInstaller) bool {
		return i.ID.String() == chi.URLParam(r, "id") && i.runs(time.Now().Unix())
	})
	if n < 0 {
		c.mu.Unlock()
		refuse(w, http.StatusNotFound, papers.CodeNotFound, errors.New("there is no such installer, or it has ended"))
		return
	}
	f, err := c.files(c.installers.List[n].Installer, c.address(r))
	c.mu.Unlock()
	if err != nil {
		refuseWith(w, err)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+f.Name+`"`)
	c.giveOut(w, r, "windows-amd64-setup")
}

var errNoAgents = &refusal{http.StatusConflict, papers.CodeNoAgents, "this server has no program for the computers that it could give out"}
