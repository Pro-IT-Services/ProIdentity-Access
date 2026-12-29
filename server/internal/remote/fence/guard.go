//go:build linux

package fence

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"proidentity/remote/local"
)

// SayEvery is how often guard sets its rules again and tells Control how they stand.
const SayEvery = 20 * time.Second

// Guard is "proidentity guard", a container in the network of the Docker host. It knows the addresses of relay and tunnel only from
// docker-compose.remote.yml, never from these two. Control gives the relay no port in the local network without its word.
func Guard(run string) error {
	guarded, bind, err := guardSettings(os.Getenv("PROIDENTITY_GUARDED"), os.Getenv("PROIDENTITY_REMOTE_BIND"), os.Getenv("PROIDENTITY_REMOTE_PORT"))
	if err != nil {
		return err
	}
	outside := cmp.Or(os.Getenv("PROIDENTITY_TUNNEL_PORT"), "0") // of this host, if Docker opens one for computers outside
	build, err := local.Build()
	if err != nil {
		return err
	}
	pause := SayEvery
	for said := ""; ; time.Sleep(pause) {
		m := local.Message{Do: "guard", Build: build, Args: []string{bind.String(), outside}}
		if m.Routers, err = stand(guarded, bind, outside); err != nil {
			m.Text = err.Error()
		}
		again, err := tell(run, m)
		if again {
			return nil
		}
		if text := fmt.Sprint(m.Text, " ", err); text != said {
			fmt.Println("firewall:", strings.TrimSpace(m.Text+" "), "server program:", err)
			said = text
		}
		if pause = SayEvery; err != nil { // the server is just starting, and the port waits for our word
			pause = time.Second
		}
	}
}

func guardSettings(guarded, bind, port string) (list []netip.Addr, at netip.AddrPort, err error) {
	for _, s := range strings.Fields(guarded) {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			return nil, at, fmt.Errorf("PROIDENTITY_GUARDED: %q isn't an IPv4 address", s)
		}
		list = append(list, a)
	}
	if len(list) == 0 {
		return nil, at, errors.New("PROIDENTITY_GUARDED names no address")
	}
	at, err = netip.ParseAddrPort(net.JoinHostPort(bind, port))
	return list, at, err
}

// stand sets the rules, and gives the routers of this host. The host's own address in the networks of relay and tunnel is among them:
// Docker uses it for what it passes on itself.
func stand(guarded []netip.Addr, bind netip.AddrPort, outside string) (routers []netip.Addr, err error) {
	port, err := strconv.ParseUint(outside, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("PROIDENTITY_TUNNEL_PORT: %w", err)
	}
	if port != 0 {
		if _, err := Published(uint16(port)).Set(); err != nil {
			return nil, err
		}
	}
	if _, err := Private(bind.Addr(), bind.Port()).Set(); err != nil {
		return nil, err
	}
	for _, a := range guarded {
		if _, err := Container(a).Set(); err != nil {
			return nil, err
		}
	}
	if routers, err = Routers(); err != nil {
		return nil, err
	}
	own, err := net.InterfaceAddrs()
	for _, o := range own {
		if p, err := netip.ParsePrefix(o.String()); err == nil {
			for _, a := range guarded {
				if p.Contains(a) {
					routers = append(routers, p.Addr())
				}
			}
		}
	}
	return routers, err
}

func tell(run string, m local.Message) (again bool, err error) {
	c, err := local.Dial(local.Path(run))
	if err != nil {
		return false, err
	}
	defer c.Close()
	if err := c.Send(m); err != nil {
		return false, err
	}
	c.GiveUpAfter(10 * time.Second)
	a, fds, err := c.Receive()
	local.CloseAll(fds)
	return a.Do == "restart", err
}
