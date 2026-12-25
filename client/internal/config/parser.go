package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Parse reads a WireGuard .conf file and returns a TunnelConfig.
// It supports multiple [Peer] sections.
func Parse(r io.Reader) (*TunnelConfig, error) {
	cfg, _, err := parse(r)
	return cfg, err
}

// parse also returns where a number is that it couldn't read and left out.
func parse(r io.Reader) (cfg *TunnelConfig, unread []string, err error) {
	cfg = &TunnelConfig{}
	var badNumber *strconv.NumError
	var currentSection string
	var currentPeer *PeerConfig

	scanner := bufio.NewScanner(r)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		// Skip comments and empty lines
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		// A comment can follow a section header, too. With a "=" in it, the header
		// would count as a key and its peer would be lost.
		if strings.HasPrefix(line, "[") {
			line, _, _ = strings.Cut(line, "#")
			line = strings.TrimSpace(line)
		}

		// Section header
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			// Save previous peer if any: every section can follow it
			if currentPeer != nil {
				cfg.Peers = append(cfg.Peers, *currentPeer)
				currentPeer = nil
			}
			section := strings.ToLower(line[1 : len(line)-1])
			switch section {
			case "interface":
				currentSection = "interface"
			case "peer":
				currentPeer = &PeerConfig{}
				currentSection = "peer"
			default:
				currentSection = "unknown"
			}
			continue
		}

		// No key starts like this. As one, it would leave out a peer without a word.
		if strings.HasPrefix(line, "[") {
			return nil, nil, &Problem{Line: lineNum}
		}

		// Key = Value
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			return nil, nil, &Problem{Line: lineNum}
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		// Strip inline comments
		if idx := strings.Index(val, " #"); idx != -1 {
			val = strings.TrimSpace(val[:idx])
		}

		switch currentSection {
		case "interface":
			// unknown keys silently ignored
			if errors.As(parseInterfaceKey(&cfg.Interface, key, val), &badNumber) {
				unread = append(unread, "[Interface] "+key)
			}
		case "peer":
			if currentPeer == nil {
				currentPeer = &PeerConfig{}
			}
			// unknown keys silently ignored
			if errors.As(parsePeerKey(currentPeer, key, val), &badNumber) {
				unread = append(unread, "[Peer] "+key)
			}
		default:
			// key before any section — ignore (e.g. Name = ...)
		}
	}

	// Append last peer
	if currentPeer != nil {
		cfg.Peers = append(cfg.Peers, *currentPeer)
	}

	if err := scanner.Err(); err != nil {
		return nil, nil, fmt.Errorf("read error: %w", err)
	}

	if cfg.Interface.PrivateKey == "" {
		return nil, nil, &Problem{Place: "[Interface] PrivateKey"}
	}
	if len(cfg.Interface.Addresses) == 0 {
		return nil, nil, &Problem{Place: "[Interface] Address"}
	}

	// Default MTU
	if cfg.Interface.MTU == 0 {
		cfg.Interface.MTU = 1420
	}

	return cfg, unread, nil
}

// ParseString parses a WireGuard config from a string.
func ParseString(s string) (*TunnelConfig, error) {
	return Parse(strings.NewReader(s))
}

func parseInterfaceKey(iface *InterfaceConfig, key, val string) error {
	switch strings.ToLower(key) {
	case "privatekey":
		iface.PrivateKey = val
	case "address":
		for _, addr := range strings.Split(val, ",") {
			addr = strings.TrimSpace(addr)
			if addr != "" {
				iface.Addresses = append(iface.Addresses, addr)
			}
		}
	case "dns":
		for _, d := range strings.Split(val, ",") {
			d = strings.TrimSpace(d)
			if d != "" {
				iface.DNS = append(iface.DNS, d)
			}
		}
	case "mtu":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid MTU %q: %w", val, err)
		}
		iface.MTU = n
	case "listenport":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid ListenPort %q: %w", val, err)
		}
		iface.ListenPort = n
	case "postup", "postdown", "preup", "predown", "table", "saveconfig":
		// Accepted but ignored — these are script hooks not applicable to userspace
	default:
		return fmt.Errorf("unknown Interface key %q", key)
	}
	return nil
}

func parsePeerKey(peer *PeerConfig, key, val string) error {
	switch strings.ToLower(key) {
	case "publickey":
		peer.PublicKey = val
	case "presharedkey":
		peer.PresharedKey = val
	case "allowedips":
		for _, ip := range strings.Split(val, ",") {
			ip = strings.TrimSpace(ip)
			if ip != "" {
				peer.AllowedIPs = append(peer.AllowedIPs, ip)
			}
		}
	case "endpoint":
		peer.Endpoint = val
	case "persistentkeepalive":
		if strings.EqualFold(val, "off") || val == "0" {
			peer.PersistentKeepalive = 0
			break
		}
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid PersistentKeepalive %q: %w", val, err)
		}
		peer.PersistentKeepalive = n
	default:
		return fmt.Errorf("unknown Peer key %q", key)
	}
	return nil
}
