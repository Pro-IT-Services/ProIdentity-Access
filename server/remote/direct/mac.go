package direct

import "strings"

// What macOS prints. It stands here so that it is tested on every system.

func cardOf(route string) (card string, ok bool) {
	for l := range strings.Lines(route) {
		if c, found := strings.CutPrefix(strings.TrimSpace(l), "interface: "); found {
			return c, true
		}
	}
	return "", false
}

func hasPort(list, card string) bool {
	for l := range strings.Lines(list) {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "VLAN Configurations") {
			return false
		} else if card != "" && l == "Device: "+card {
			return true
		}
	}
	return false
}
