//go:build linux

// Package host prepares the machine for relay and tunnel: which service this server is, the
// two accounts, the folders and the units. In Docker the image and docker-compose.remote.yml
// have done most of it.
package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Host is where this server has its things.
type Host struct {
	Service  string `json:"-"` // name of the unit, without .service
	Program  string `json:"program"`
	Settings string `json:"settings"`
	State    string `json:"state"`
	Run      string `json:"run"`

	// Containers means that relay and tunnel are containers, and systemd isn't there.
	Containers bool `json:"-"`

	etc string // "/etc", another folder in tests
}

// booted is there if systemd runs this machine. Tests have another one.
var booted = "/run/systemd/system"

// Find works out where everything is. An error means that remote management can't be used
// here. The VPN server doesn't need any of it.
func Find(settings string) (Host, error) {
	h := Host{Service: "proidentity", etc: "/etc"}
	var err error
	if h.Program, err = os.Executable(); err != nil {
		return h, err
	}
	if h.Settings, err = filepath.Abs(settings); err != nil {
		return h, err
	}
	if _, err := os.Stat(booted); err == nil {
		if h.Service, err = ownUnit(); err != nil {
			return h, err
		}
	} else {
		if name := os.Getenv("PROIDENTITY_SERVICE_NAME"); name != "" {
			h.Service = name
		}
		a, err := h.accounts()
		if err != nil {
			return h, err
		}
		h.Containers = a.fixed()
	}
	if !unitName.MatchString(h.Service) {
		return h, fmt.Errorf("the service has the name %q, which can't be used", h.Service)
	}
	h.Run = "/run/" + h.Service
	if h.State = os.Getenv("PROIDENTITY_REMOTE_DIR"); h.State == "" {
		h.State = "/var/lib/" + h.Service + "/remote"
	}
	return h, nil
}

var unitName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.-]*$`)

// ownUnit is the unit that systemd has started this process as. Two things must fit: the
// name of the group of processes, and what systemd says about this unit. Only then the units
// of relay and tunnel can be named after it.
func ownUnit() (string, error) {
	groups, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	unit := unitIn(string(groups))
	if unit == "" {
		return "", errors.New("this server wasn't started as a service of systemd")
	}
	said, err := output("systemctl", "show", "--property=MainPID", "--value", unit+".service")
	if err != nil {
		return "", err
	}
	if said != strconv.Itoa(os.Getpid()) {
		return "", fmt.Errorf("systemd doesn't take this server for the service %s", unit)
	}
	return unit, nil
}

// unitIn finds the service in the text of /proc/self/cgroup, of the new and the old kind.
func unitIn(groups string) string {
	for line := range strings.Lines(groups) {
		_, rest, _ := strings.Cut(strings.TrimSpace(line), ":")
		kind, path, _ := strings.Cut(rest, ":")
		if kind != "" && kind != "name=systemd" {
			continue
		}
		parts := strings.Split(path, "/")
		for _, p := range slices.Backward(parts) {
			if name, ok := strings.CutSuffix(p, ".service"); ok {
				return name
			}
		}
	}
	return ""
}

// output runs a program of the system. None of them may keep us waiting for ever.
func output(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return text, fmt.Errorf("%s %s: %w: %s", name, args[0], err, text)
	}
	return text, nil
}

// --- folders -----------------------------------------------------------------------------

// PrepareRun makes the folder for the local sockets.
func (h Host) PrepareRun() error { return folder(h.Run, 0o755, 0) }

// PrepareRelay makes the folder in which the relay has its own sockets.
func (h Host) PrepareRelay(user int) error { return folder(filepath.Join(h.Run, "relay"), 0o755, user) }

// PrepareState makes the folder in which everything is kept.
func (h Host) PrepareState() error {
	if err := os.MkdirAll(filepath.Dir(h.State), 0o755); err != nil {
		return err
	}
	return folder(h.State, 0o700, 0)
}

// folder makes a folder of this user, or takes one that is there only if nobody else can
// change what is in it.
func folder(path string, mode os.FileMode, user int) error {
	err := os.Mkdir(path, mode)
	if err == nil || errors.Is(err, os.ErrExist) && user != 0 {
		// Its owner is one of ours. Nobody but us can make or rename anything around it.
		return errors.Join(os.Lchown(path, user, user), os.Chmod(path, mode))
	}
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	i, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if s, ok := i.Sys().(*syscall.Stat_t); !ok || !i.IsDir() || int(s.Uid) != os.Getuid() || i.Mode()&0o022 != 0 {
		return fmt.Errorf("%s isn't a folder that only this server can change", path)
	}
	return os.Chmod(path, mode)
}

// Write replaces a file in one step, so there is never half of it.
func Write(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	err = errors.Join(err, f.Chmod(mode), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// --- the list of the servers on this machine -----------------------------------------------

// ServersFile is what the commands read. They run in the shell of a person or in cron, so
// they can't find out by themselves which server is meant.
func (h Host) ServersFile() string { return filepath.Join(h.etc, "proidentity-remote.json") }

// WriteServer enters this server. Several can start at once.
func (h Host) WriteServer() error {
	lock, err := os.OpenFile(h.ServersFile()+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	list, err := Servers(h.ServersFile())
	if err != nil {
		list = map[string]Host{} // damaged: the others enter themselves again at their start
	}
	if list[h.Service] == h.entry() {
		return nil
	}
	list[h.Service] = h
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return Write(h.ServersFile(), append(b, '\n'), 0o644)
}

func (h Host) entry() Host {
	return Host{Program: h.Program, Settings: h.Settings, State: h.State, Run: h.Run}
}

const DefaultServersFile = "/etc/proidentity-remote.json"

func Servers(file string) (map[string]Host, error) {
	list := map[string]Host{}
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return list, nil
	}
	if err != nil {
		return nil, err
	}
	return list, json.Unmarshal(b, &list)
}

// ErrNone: nobody has ever switched it on here.
var ErrNone = errors.New("remote management isn't switched on for any server on this machine")

// Choose returns the server that is meant: the only one, or the one with this name.
func Choose(list map[string]Host, service string) (Host, error) {
	names := slices.Sorted(maps.Keys(list))
	if service == "" && len(names) == 1 {
		service = names[0]
	}
	h, ok := list[service]
	h.Service = service
	switch {
	case ok:
		return h, nil
	case len(names) == 0:
		return h, ErrNone
	case service == "":
		return h, fmt.Errorf("this machine has several servers. Choose one with --service: %s", strings.Join(names, ", "))
	default:
		return h, fmt.Errorf("there is no server %q here, only %s", service, strings.Join(names, ", "))
	}
}
