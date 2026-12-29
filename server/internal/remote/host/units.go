//go:build linux

package host

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The first words of our units. Another file with such a name is left alone.
const written = "# Written by ProIdentity Access."

// Part is relay or tunnel.
type Part struct {
	Name      string // the word that starts it, and the end of the unit's name
	User      string
	MaxMemory uint64
	More      string // further lines
}

// The tunnel's port is the only one that the internet reaches. So a flood there takes one processor core at most, and the VPN goes first.
var parts = []Part{{"relay", RelayUser, 1 << 30, ""}, {"tunnel", TunnelUser, 768 << 20, "CPUQuota=100%\nCPUWeight=20\n"}}

// unit has no Restart=always: systemd 249 (Ubuntu 22.04) then starts a unit every five
// seconds whose ExecCondition says no, as it does with an older program. on-failure doesn't,
// and the line after it adds the ends that count as good ones.
func (h Host) unit(p Part, memory uint64) string {
	return fmt.Sprintf(`%[1]s Changes are overwritten at the next start of %[2]s.service.
[Unit]
Description=ProIdentity Access %[3]s
StartLimitIntervalSec=0
[Service]
ExecCondition=%[4]s %[3]s --supported
ExecStart=%[4]s %[3]s %[5]s
User=%[6]s
Group=%[6]s
Restart=on-failure
RestartForceExitStatus=0 SIGHUP SIGINT SIGTERM SIGPIPE
RestartSec=5
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
MemoryMax=%[7]d
OOMScoreAdjust=800
LimitNOFILE=16384
%[8]s[Install]
WantedBy=multi-user.target
`, written, h.Service, p.Name, quote(h.Program), quote(h.Run), p.User, min(p.MaxMemory, memory/4), p.More)
}

// quote writes a path the way systemd reads it.
func quote(path string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(path) + `"`
}

func (h Host) unitFile(p Part) string {
	return filepath.Join(h.etc, "systemd/system", h.Service+"-"+p.Name+".service")
}

// StartUnits writes the units if they are missing or differ, and starts them.
func (h Host) StartUnits() error {
	if h.Containers {
		return nil
	}
	info, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return err
	}
	memory, err := memoryIn(string(info))
	if err != nil {
		return err
	}
	changed, err := h.writeUnits(memory)
	if err != nil {
		return err
	}
	if changed {
		if _, err := output("systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	// Without waiting: this server may itself just be starting, together with the machine.
	_, err = output("systemctl", append([]string{"--no-block", "enable", "--now"}, h.units()...)...)
	return err
}

func (h Host) writeUnits(memory uint64) (changed bool, err error) {
	for _, p := range parts {
		file, want := h.unitFile(p), h.unit(p, memory)
		have, err := os.ReadFile(file)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return changed, err
		}
		if string(have) == want {
			continue
		}
		if err == nil && !strings.HasPrefix(string(have), written) {
			return changed, fmt.Errorf("%s isn't from ProIdentity Access. Rename it first", file)
		}
		if err := Write(file, []byte(want), 0o644); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

func (h Host) units() (names []string) {
	for _, p := range parts {
		names = append(names, filepath.Base(h.unitFile(p)))
	}
	return names
}

// RemoveUnits stops and deletes the units, if there are any of ours.
func (h Host) RemoveUnits() error {
	if h.Containers {
		return nil
	}
	var errs []error
	removed := false
	for _, p := range parts {
		file := h.unitFile(p)
		if have, err := os.ReadFile(file); err != nil || !strings.HasPrefix(string(have), written) {
			continue
		}
		_, err := output("systemctl", "disable", "--now", filepath.Base(file))
		errs = append(errs, err, os.Remove(file))
		removed = true
	}
	if removed {
		_, err := output("systemctl", "daemon-reload")
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// memoryIn is the machine's memory in bytes, from the text of /proc/meminfo.
func memoryIn(info string) (uint64, error) {
	for line := range strings.Lines(info) {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "MemTotal:" {
			kb, err := strconv.ParseUint(f[1], 10, 64)
			return kb << 10, err
		}
	}
	return 0, errors.New("the machine doesn't say how much memory it has")
}
