package firewall

import (
	"errors"
	"log"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/ti-mo/conntrack"
)

// A rule decides about new connections only: the packets of an open one pass
// before the rules are read. So taking a rule away is not enough, the open
// connections it allowed have to be ended as well.

// flowTable is the part of conntrack, the kernel's table of open connections,
// that is used here (faked in tests).
type flowTable interface {
	Dump(*conntrack.DumpOptions) ([]conntrack.Flow, error)
	Delete(conntrack.Flow) error
	Close() error
}

func openConntrack() (flowTable, error) { return conntrack.Dial(nil) }

// endFlows ends the open connections that match. A failure is only logged: the
// rules are gone by now, so no new connection can be opened either way.
func (m *Manager) endFlows(clientIP string, match func(f conntrack.Flow, client netip.Addr) bool) {
	client, err := netip.ParseAddr(clientIP)
	if err != nil || m.openFlows == nil {
		return
	}
	table, err := m.openFlows()
	if err != nil {
		log.Printf("warn: end open connections of %s: %v", clientIP, err)
		return
	}
	defer table.Close()
	flows, err := table.Dump(nil)
	if err != nil {
		log.Printf("warn: list open connections of %s: %v", clientIP, err)
		return
	}
	for _, f := range flows {
		if !match(f, client) {
			continue
		}
		// One that has ended by itself meanwhile is fine.
		if err := table.Delete(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("warn: end open connection of %s to %s: %v", clientIP, f.TupleReply.IP.SourceAddress, err)
		}
	}
}

func anyCovers(rules []ruleKey, f conntrack.Flow) bool {
	for _, k := range rules {
		if k.covers(f) {
			return true
		}
	}
	return false
}

// covers reports whether the rule lets f through. Where the replies come from
// is where the connection really goes, after any port forwarding, and that is
// what the rule was compared with.
func (k ruleKey) covers(f conntrack.Flow) bool {
	if k.dst != "" {
		dst, err := netip.ParsePrefix(k.dst)
		if err != nil || !dst.Contains(f.TupleReply.IP.SourceAddress) {
			return false
		}
	}
	if k.proto != "" && k.proto != protoNames[f.TupleOrig.Proto.Protocol] {
		return false
	}
	if k.dport == "" {
		return true
	}
	first, last, isRange := strings.Cut(k.dport, ":")
	if !isRange {
		last = first
	}
	low, err1 := strconv.Atoi(first)
	high, err2 := strconv.Atoi(last)
	port := int(f.TupleReply.Proto.SourcePort)
	return err1 == nil && err2 == nil && low <= port && port <= high
}

var protoNames = map[uint8]string{6: "tcp", 17: "udp"}
