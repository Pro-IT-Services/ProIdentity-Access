package config

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Problem says where a text isn't a complete WireGuard configuration. Only where:
// what is written there can be a private key.
type Problem struct {
	Line  int    // the line that isn't "Key = Value", or 0
	Place string // what is missing or can't be read, e.g. "[Peer] 2 AllowedIPs"
}

func (p *Problem) Error() string {
	if p.Line > 0 {
		return fmt.Sprintf("line %d: expected \"Key = Value\"", p.Line)
	}
	return p.Place + " is missing or can't be read"
}

// Check is a stricter ParseString, for a text a person wants to import or share.
// ParseString leaves out what it can't read, and other apps refuse the same text or
// leave out something else.
func Check(text string) (*TunnelConfig, error) {
	cfg, unread, err := parse(strings.NewReader(text))
	if err != nil {
		return nil, err
	}
	if len(unread) > 0 {
		return nil, &Problem{Place: unread[0]}
	}
	switch i := cfg.Interface; {
	case !isKey(i.PrivateKey):
		return nil, &Problem{Place: "[Interface] PrivateKey"}
	case !areNetworks(i.Addresses):
		return nil, &Problem{Place: "[Interface] Address"}
	case !isUint16(i.MTU):
		return nil, &Problem{Place: "[Interface] MTU"}
	case !isUint16(i.ListenPort):
		return nil, &Problem{Place: "[Interface] ListenPort"}
	case slices.ContainsFunc(i.DNS, func(s string) bool { return !isHost(s) }):
		return nil, &Problem{Place: "[Interface] DNS"}
	case len(cfg.Peers) == 0:
		return nil, &Problem{Place: "[Peer]"}
	}
	for n, p := range cfg.Peers {
		section := "[Peer]"
		if len(cfg.Peers) > 1 {
			section = fmt.Sprintf("[Peer] %d", n+1)
		}
		switch {
		case !isKey(p.PublicKey):
			return nil, &Problem{Place: section + " PublicKey"}
		case p.PresharedKey != "" && !isKey(p.PresharedKey):
			return nil, &Problem{Place: section + " PresharedKey"}
		case !areNetworks(p.AllowedIPs):
			return nil, &Problem{Place: section + " AllowedIPs"}
		case p.Endpoint != "" && !isEndpoint(p.Endpoint):
			return nil, &Problem{Place: section + " Endpoint"}
		case !isUint16(p.PersistentKeepalive):
			return nil, &Problem{Place: section + " PersistentKeepalive"}
		}
	}
	return cfg, nil
}

func isKey(s string) bool {
	key, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(key) == 32
}

func isUint16(n int) bool { return n >= 0 && n <= 65535 }

// areNetworks: at least one address, each with or without a prefix length.
func areNetworks(list []string) bool {
	for _, s := range list {
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
			continue
		}
		if _, err := netip.ParsePrefix(s); err != nil {
			return false
		}
	}
	return len(list) > 0
}

// hostName: the last part starts with a letter, or it would be an IP address with a
// mistake in it. The library on Android refuses the same.
var hostName = regexp.MustCompile(`^([0-9A-Za-z]([0-9A-Za-z-]{0,61}[0-9A-Za-z])?\.)*[A-Za-z]([0-9A-Za-z-]{0,61}[0-9A-Za-z])?\.?$`)

// isHost: an IP address or the name of a computer or domain.
func isHost(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == "" // a zone is an interface of this computer
	}
	return len(s) <= 253 && hostName.MatchString(s)
}

// isEndpoint: a host and a port. Only an IPv6 address stands in brackets.
func isEndpoint(s string) bool {
	host, port, err := net.SplitHostPort(s)
	n, portErr := strconv.ParseUint(port, 10, 16)
	return err == nil && portErr == nil && n > 0 && isHost(host) &&
		strings.Contains(host, ":") == strings.HasPrefix(s, "[")
}
