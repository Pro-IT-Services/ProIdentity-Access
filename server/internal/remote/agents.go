//go:build linux

package remote

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/internal/requestip"
	"proidentity/remote/installer"
	"proidentity/remote/papers"
	"proidentity/remote/relsig"
	"proidentity/remote/update"
)

// What this server gives to devices: the released files of the agent. Everybody can load them, also while remote management is off, so nobody
// on the internet hears from them whether it is on. They are neither secret nor do they give anybody anything, and whoever installs them
// checks them again.

// agents are these files, and who has which version (updates.go).
type agents struct {
	pack    *update.Package // nil: not looked at yet, or there are none that could be given out
	trouble string          // why, for a person
	updates
}

func (a *agents) version() string {
	if a.pack == nil {
		return ""
	}
	return a.pack.Version
}

func (a *agents) file(system string) (relsig.AgentFile, bool) {
	if a.pack == nil {
		return relsig.AgentFile{}, false
	}
	return a.pack.File(system)
}

// releaseKeys is replaced in tests.
var releaseKeys = relsig.Builtin

// lookAtAgents checks all of them once, when it is switched on or somebody opens the page for that: signatures, sizes and checksums. If
// something is wrong, nothing is given out.
func (c *Control) lookAtAgents() {
	c.mu.Lock()
	on := c.setup != nil && !c.off
	c.mu.Unlock()
	if !on {
		return
	}
	c.openAgents()
}

func (c *Control) openAgents() {
	c.opening.Lock()
	defer c.opening.Unlock()
	c.mu.Lock()
	done := c.agents.pack != nil || c.agents.trouble != ""
	c.mu.Unlock()
	if done {
		return
	}
	pack, err := update.Open(agentsFolder(), releaseKeys())
	c.mu.Lock()
	defer c.mu.Unlock()
	if errors.Is(err, os.ErrNotExist) {
		err = errors.New("the folder agents, or a file in it, is missing. An update of the server brings it")
	}
	if err != nil {
		c.agents.trouble = err.Error()
		log.Printf("ERROR: remote management: this server gives out no agent: %v", err)
		if c.setup != nil && !c.off {
			c.note(store.Event{Kind: papers.AlertAgents, Detail: err.Error()})
		}
		return
	}
	c.agents.pack = pack
	c.newRelease()
}

// agentRelease is the signed text of these files.
func (c *Control) agentRelease(w http.ResponseWriter, _ *http.Request) {
	c.openAgents()
	c.mu.Lock()
	pack := c.agents.pack
	c.mu.Unlock()
	if pack == nil {
		refuseWith(w, errNoAgents)
		return
	}
	reply(w, papers.Released{Release: pack.Text, Signatures: papers.Bytes(pack.Signatures)})
}

// agentInstall is the script for the line. The one for Linux and the Mac is a released file, and the line has its checksum.
func (c *Control) agentInstall(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("system") != "windows" {
		c.program(w, r, "unix-setup")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, installer.Windows())
}

func (c *Control) agentProgram(w http.ResponseWriter, r *http.Request) {
	c.program(w, r, r.FormValue("system"))
}

func (c *Control) program(w http.ResponseWriter, r *http.Request, system string) {
	if !c.limits.stranger("program", requestip.ClientIP(r), 60, time.Minute) { // a whole branch office may come from one address
		refuse(w, http.StatusTooManyRequests, papers.CodeLimit, errors.New("too many downloads"))
		return
	}
	c.openAgents()
	c.giveOut(w, r, system)
}

func (c *Control) giveOut(w http.ResponseWriter, r *http.Request, system string) {
	c.mu.Lock()
	pack := c.agents.pack
	c.mu.Unlock()
	if pack == nil {
		refuseWith(w, errNoAgents)
		return
	}
	if _, ok := pack.File(system); !ok {
		refuse(w, http.StatusNotFound, papers.CodeNotFound, fmt.Errorf("there is no agent for %.40q", system))
		return
	}
	f, err := pack.Open(system)
	if err != nil {
		log.Printf("ERROR: remote management: %v", err)
		refuseWith(w, errNoAgents)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(atOnce(w), r, "", pack.Date, f)
}

// agentsFolder comes with the server's package. It is found like the migrations.
func agentsFolder() string {
	if dir := os.Getenv("PROIDENTITY_AGENTS_DIR"); dir != "" {
		return dir
	}
	if i, err := os.Stat("agents"); err == nil && i.IsDir() {
		return "agents"
	}
	program, _ := os.Executable()
	return filepath.Join(filepath.Dir(program), "..", "agents")
}
