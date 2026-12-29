//go:build !linux

package udpbatch

import "net/netip"

// Only the server needs it, and that is a Linux program.
const infoSpace = 0

func readInfo([]byte) netip.Addr { return netip.Addr{} }

func (c *Conn) Info(netip.Addr) []byte { return nil }
