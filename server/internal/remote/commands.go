//go:build linux

package remote

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"proidentity/internal/remote/host"
	"proidentity/internal/remote/store"
	"proidentity/remote/local"
	"proidentity/remote/papers"
)

const usage = `Usage: proidentity remote [--service NAME] COMMAND

  status        shows how remote management is doing
  confirm CODE  the code that the Access app shows, when it asks for this: the last step of
                setting it up, or of adding the second person who may confirm changes, or a new
                phone for the 6-digit codes
  reset-2fa USERNAME
                for somebody alone who has lost the phone with the 6-digit codes. This person
                signs in with the password then, and sets it up anew within an hour
  off           switches it off. Everything stays stored
  outside off   closes the port for computers outside the network, and forgets their places
`

// notOn is the exit code if it was never switched on. For docker/remote.sh every other one but 0 means that "off" hasn't worked.
const notOn = 3

// Command is "proidentity remote ...", for root. The running server does the work.
func Command(args []string, out, errOut io.Writer) int {
	service := ""
	if len(args) >= 2 && args[0] == "--service" {
		service, args = args[1], args[2:]
	}
	if len(args) == 0 || !slices.Contains(append([]string{"status", "confirm", "off", "outside", "reset-2fa"}, labWords...), args[0]) {
		fmt.Fprint(errOut, usage)
		return 2
	}
	text, code, err := ask(host.DefaultServersFile, service, args)
	if err != nil {
		fmt.Fprintf(errOut, "ERROR: %v\n", err)
		if errors.Is(err, host.ErrNone) {
			return notOn
		}
		return 1
	}
	fmt.Fprintln(out, text)
	return code
}

func ask(servers, service string, args []string) (text string, code int, err error) {
	list, err := host.Servers(servers)
	if err != nil {
		return "", 0, err
	}
	h, err := host.Choose(list, service)
	if err != nil {
		return "", 0, err
	}
	conn, err := local.Dial(local.Path(h.Run))
	if err != nil {
		return "", 0, fmt.Errorf("the server %s doesn't answer. Is it running, and are you root? (%w)", h.Service, err)
	}
	defer conn.Close()
	// If this fails, the server has already ended the connection, as the next step shows.
	_ = conn.Send(local.Message{Do: "command", Args: args})
	conn.GiveUpAfter(2 * time.Minute)
	m, fds, err := conn.Receive()
	local.CloseAll(fds)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return "", 0, fmt.Errorf("the server doesn't answer. See: journalctl -u %s", h.Service)
	}
	if err != nil {
		return "", 0, errors.New("the server has refused the command. Only root may use it")
	}
	return m.Text, m.Code, nil
}

func (c *Control) command(conn *local.Conn) {
	defer conn.Close()
	m, fds, err := conn.Receive()
	local.CloseAll(fds)
	if err != nil || len(m.Args) == 0 {
		return
	}
	if m.Do == "guard" { // in Docker, every 20 seconds
		c.guardSays(conn, m)
		return
	}
	if m.Do != "command" {
		return
	}
	text, code := c.run(m.Args)
	_ = conn.Send(local.Message{Do: "answer", Text: text, Code: code})
}

func (c *Control) run(args []string) (text string, code int) {
	switch args[0] {
	case "status":
		return c.status()
	case "off":
		if err := c.switchOff(store.Event{}); errors.Is(err, errNeverOn) {
			return "ERROR: " + err.Error(), notOn
		} else if err != nil {
			return "ERROR: " + err.Error(), 1
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.setup == nil {
			return "Remote management is off, and stays off. But its settings can't be read: " + c.problem, 0
		}
		return "Remote management is off. No device and no app can connect any more.", 0
	case "outside":
		if len(args) != 2 || args[1] != "off" { // on goes only in the panel, or with an installer
			return usage, 2
		}
		if err := c.setOutside(papers.SetOutside{}, store.Event{}); err != nil {
			return "ERROR: " + err.Error(), 1
		}
		return "Computers outside can't connect any more.", 0
	case "reset-2fa":
		if len(args) != 2 {
			return usage, 2
		}
		text, err := c.resetSecond(args[1])
		if err != nil {
			return "ERROR: " + err.Error(), 1
		}
		return text, 0
	case "confirm":
		text, err := c.confirm(strings.Join(args[1:], ""))
		if err != nil {
			return "ERROR: " + err.Error(), 1
		}
		return text, 0
	}
	return c.lab(args)
}

// status is for a person: how it is, what is wrong and what to do.
func (c *Control) status() (text string, code int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.problem != "":
		return "Remote management: paused\n  " + c.problem, 1
	case c.setup == nil:
		return "Remote management: off", 0
	case c.off:
		return "Remote management: switched off", 0
	case c.paused() != "":
		return "Remote management: paused\n  " + c.paused(), 1
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Remote management: on\n  Relay:  %s\n  Tunnel: %s", c.relay.line(c.wanted(&c.relay)), c.tunnel.line(c.wanted(&c.tunnel)))
	for _, p := range []*part{&c.relay, &c.tunnel} {
		for _, s := range c.wanted(p) {
			if slices.Contains(p.has, s) {
				continue
			}
			code = 1
			if why := p.trouble[s]; why != "" {
				fmt.Fprintf(&b, "\n  Can't open %v: %s", s, why)
			}
		}
	}
	if c.relay.conn == nil || c.tunnel.conn == nil {
		fmt.Fprintf(&b, "\n  %s", c.missing())
	}
	if why := c.closed(); c.outside.On && why != "" {
		code = 1
		b.WriteString("\n  Computers outside can't connect: " + why)
	}
	for _, l := range c.lacks {
		code = 1
		b.WriteString("\n  " + l)
	}
	switch c.state() {
	case papers.StateSetup:
		b.WriteString("\n  Nobody has set it up yet: a full admin opens the Access app, page Remote management")
	case papers.StateConfirm:
		for _, p := range c.waitingSetups() {
			fmt.Fprintf(&b, "\n  %q has set it up on %q at %s. If that is right, run the line that this app shows.", p.Username, p.Computer, time.Unix(p.At, 0).Format("2006-01-02 15:04"))
		}
	}
	if c.on() {
		n := map[string]int{}
		for _, d := range c.setup.Agents {
			n[d.State]++
			if d.events != nil {
				n["connected"]++
			}
		}
		open, watched, keys, computers, phones := 0, 0, 0, 0, 0
		for _, s := range c.sessions {
			if s.scans != nil {
				continue
			}
			if s.runs && s.watched == nil {
				open++
			} else if s.runs {
				watched++
			}
		}
		for _, p := range c.list.People {
			if len(p.Keys) > 0 {
				keys++
			}
			if len(p.Computers) > 0 {
				computers++
			}
			if len(p.Phones) > 0 {
				phones++
			}
		}
		reached := ""
		if len(c.access.targets) > 0 {
			reached = fmt.Sprintf(", and %d that are reached through them", len(c.access.targets))
		}
		fmt.Fprintf(&b, "\n  Devices: %d, %d connected, %d waiting%s\n  People with a security key: %d, with a phone: %d, with the code from the phone: %d\n  Connections: %d, live views: %d\n  Recordings: %d\n  Code of the main key: %s",
			n[accepted], n["connected"], n[waiting], reached, keys, phones, computers, open, watched, len(c.recordings.facts()), c.keys.code())
		if err := c.older(true); err != nil {
			code = 1
			b.WriteString("\n  " + err.Error())
		}
	}
	return b.String(), code
}

func (c *Control) missing() string {
	if c.host.Containers {
		return "Start the containers: sudo proidentity remote on"
	}
	return "See: systemctl status " + c.host.Service + "-relay " + c.host.Service + "-tunnel"
}
