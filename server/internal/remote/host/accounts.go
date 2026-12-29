//go:build linux

package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The accounts of relay and tunnel. The plain name proidentity is never used: our script for
// Proxmox makes a login with it that may do everything.
const (
	RelayUser  = "proidentity-relay"
	TunnelUser = "proidentity-tunnel"
)

var users = []string{RelayUser, TunnelUser}

// ContainerUsers are their numbers in our image, because docker-compose.remote.yml has to
// name them.
var ContainerUsers = Accounts{RelayUser: 64102, TunnelUser: 64103}

// Accounts are user numbers by name.
type Accounts map[string]int

func (a Accounts) fixed() bool {
	return a[RelayUser] == ContainerUsers[RelayUser] && a[TunnelUser] == ContainerUsers[TunnelUser]
}

// Prepare makes the state folder and the two accounts, or takes the ones it has made before.
func (h Host) Prepare() (Accounts, error) {
	if err := h.PrepareState(); err != nil {
		return nil, err
	}
	if h.Containers {
		return ContainerUsers, nil
	}
	if _, err := os.Stat(booted); err != nil {
		return nil, errors.New("it needs systemd, or our Docker image")
	}
	file := filepath.Join(h.State, "accounts")
	made, err := readAccounts(file)
	if err != nil {
		return nil, err
	}
	for _, name := range users {
		there, err := h.accounts()
		if err != nil {
			return nil, err
		}
		_, exists := there[name]
		number, ours := made[name]
		if !exists {
			// Noted before it is made. Otherwise an end in between would leave an account
			// that nobody takes for ours any more.
			made[name] = 0
			if err := writeAccounts(file, made); err != nil {
				return nil, err
			}
			if err := h.add(name); err != nil {
				return nil, err
			}
			if there, err = h.accounts(); err != nil {
				return nil, err
			}
			number, ours = 0, true
		}
		if !ours || number != 0 && number != there[name] {
			return nil, fmt.Errorf("this machine has an account %s that this installation hasn't made. If you have just restored a backup, delete it: sudo userdel %s. Otherwise rename it", name, name)
		}
		if err := h.harmless(name); err != nil {
			return nil, err
		}
		made[name] = there[name]
	}
	return made, writeAccounts(file, made)
}

func (h Host) add(name string) error {
	_, err := output("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", name)
	return err
}

func readAccounts(file string) (Accounts, error) {
	a := Accounts{}
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return a, nil
}

func writeAccounts(file string, a Accounts) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return Write(file, b, 0o600)
}

// lines are the entries of passwd or group, split at the colons.
func (h Host) lines(file string, fields int) (out [][]string, err error) {
	b, err := os.ReadFile(filepath.Join(h.etc, file))
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(string(b)) {
		if f := strings.Split(strings.TrimSpace(line), ":"); len(f) == fields {
			out = append(out, f)
		}
	}
	return out, nil
}

// accounts are the ones of ours that the machine has, whoever made them.
func (h Host) accounts() (Accounts, error) {
	list, err := h.lines("passwd", 7)
	if err != nil {
		return nil, err
	}
	a := Accounts{}
	for _, f := range list {
		if slices.Contains(users, f[0]) {
			if a[f[0]], err = strconv.Atoi(f[2]); err != nil {
				return nil, fmt.Errorf("account %s: %w", f[0], err)
			}
		}
	}
	return a, nil
}

// harmless checks that an account of ours is still one for a service: nobody can sign in with
// it, and it belongs to no group that may do anything.
func (h Host) harmless(name string) error {
	accounts, err := h.lines("passwd", 7)
	if err != nil {
		return err
	}
	groups, err := h.lines("group", 4)
	if err != nil {
		return err
	}
	changed := func(what string) error {
		return fmt.Errorf("the account %s was changed: %s", name, what)
	}
	for _, f := range accounts {
		if f[0] != name {
			continue
		}
		if n, err := strconv.Atoi(f[2]); err != nil || n < 1 || n > 999 {
			return changed("it isn't a system account any more")
		}
		if shell := filepath.Base(f[6]); shell != "nologin" && shell != "false" {
			return changed("somebody can sign in with it")
		}
		for _, g := range groups {
			if g[2] == f[3] && g[0] != name || slices.Contains(strings.Split(g[3], ","), name) {
				return changed("it is in the group " + g[0])
			}
		}
	}
	return nil
}
