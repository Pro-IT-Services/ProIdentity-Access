// Package tunnel is both sides of the tunnel for devices outside. WireGuard runs completely
// inside the program: the encrypted side is one ordinary UDP socket, the inner side is a
// TCP/IP stack in memory (gVisor). There is no network interface, no route and no right.
//
// It replaces WireGuard's own tun/netstack: that one answers ping and every closed port, and
// its TCP can't be changed, though some of its settings make connections stop (newMemStack).
package tunnel

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const (
	nicID = 1

	// innerMTU is the smallest that IPv6 allows. A device outside can sit behind another VPN
	// or a mobile network, and nothing in here could find out about a smaller one later.
	innerMTU = 1280

	// What one connection may have on the way. With gVisor's own size (1 MB and growing) the
	// first of 25 devices took 85% of the line. 192 KB allow 38 Mbit/s at 40 ms. For
	// receiving, gVisor offers the other side only half of its buffer. With more than this,
	// the 32 connections of one device would need more than their 16 MB on the server.
	serverSend    = 192 << 10
	serverReceive = 256 << 10
	deviceSend    = 256 << 10
	deviceReceive = 2 * serverSend

	tunBatch   = 32
	outPackets = 8192 // packets waiting for encryption; TCP takes a full queue for loss
)

// Counters of the filter, and of packets that found the outgoing queue full.
type Counters struct {
	In, Out, DroppedIn, DroppedOut, QueueFull uint64
}

// memStack is a tun.Device for WireGuard whose other end is a private TCP/IP stack.
type memStack struct {
	stack  *stack.Stack
	ep     *channel.Endpoint
	filter filter

	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
	events chan tun.Event

	in, out, dropIn, dropOut atomic.Uint64
}

func newMemStack(addr netip.Addr, f filter, sendBuffer, receiveBuffer int) (*memStack, error) {
	if !addr.Is6() || addr.Is4In6() {
		return nil, fmt.Errorf("inner address %v: only IPv6 is used inside the tunnel", addr)
	}
	t := &memStack{
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		}),
		ep:     channel.New(outPackets, innerMTU, ""),
		filter: f,
		events: make(chan tun.Event, 1),
	}
	t.ctx, t.cancel = context.WithCancel(context.Background())

	// The rules for remote management fix these settings (section 4). Each was measured, and
	// with gVisor's own ones connections stood still for seconds or for good.
	var (
		// Off by default, and without it 1% loss is far worse.
		sack = tcpip.TCPSACKEnabled(true)
		// No RACK: after a loss every write of the program puts its timer off again, so a
		// stream that isn't busy stands still for seconds.
		recovery = tcpip.TCPRecovery(0)
		// Not cubic: its window can reach 0 packets after a few losses in a row, and such a
		// connection never sends again. gVisor fixed it after the version WireGuard asks for.
		congestion = tcpip.CongestionControlOption("reno")
		// A connection whose first packet got lost would wait 3.5 s before it repeats anything.
		// The number of repeats grows with the shorter timer, or 15 s without a network would
		// end every connection.
		longest = tcpip.TCPMaxRTOOption(time.Second)
		repeats = tcpip.TCPMaxRetriesOption(120)
		send    = tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: sendBuffer, Max: sendBuffer}
		receive = tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: receiveBuffer, Max: receiveBuffer}
	)
	for _, o := range []tcpip.SettableTransportProtocolOption{&sack, &recovery, &congestion, &longest, &repeats, &send, &receive} {
		if err := t.stack.SetTransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			return nil, fmt.Errorf("%T: %v", o, err)
		}
	}
	if err := t.stack.CreateNIC(nicID, t.ep); err != nil {
		return nil, fmt.Errorf("network card: %v", err)
	}
	if err := t.stack.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom16(addr.As16()).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		return nil, fmt.Errorf("address: %v", err)
	}
	t.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})
	t.events <- tun.EventUp
	return t, nil
}

func (t *memStack) counters() Counters {
	return Counters{t.in.Load(), t.out.Load(), t.dropIn.Load(), t.dropOut.Load(),
		t.stack.Stats().NICs.TxPacketsDroppedNoBufferSpace.Value()}
}

// Write receives decrypted packets from WireGuard.
func (t *memStack) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := b[offset:]
		if !t.filter.allow(p, true) {
			t.dropIn.Add(1)
			continue
		}
		t.in.Add(1)
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		t.ep.InjectInbound(ipv6.ProtocolNumber, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}

// Read hands packets of the stack to WireGuard, as many as are waiting.
func (t *memStack) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n := 0
	for n == 0 {
		pkt := t.ep.ReadContext(t.ctx)
		if pkt == nil {
			return 0, os.ErrClosed
		}
		for pkt != nil {
			size := 0
			for _, part := range pkt.AsSlices() {
				size += copy(bufs[n][offset+size:], part)
			}
			whole := size == pkt.Size()
			pkt.DecRef()
			if whole && t.filter.allow(bufs[n][offset:offset+size], false) {
				t.out.Add(1)
				sizes[n] = size
				n++
			} else {
				t.dropOut.Add(1)
			}
			if n == len(bufs) || n == tunBatch {
				break
			}
			pkt = t.ep.Read()
		}
	}
	return n, nil
}

func (t *memStack) Close() error {
	t.once.Do(func() {
		t.cancel() // first, so that nobody waits for a reader that is gone
		t.stack.RemoveNIC(nicID)
		t.stack.Close()
		t.ep.Close()
		close(t.events)
	})
	return nil
}

func (t *memStack) File() *os.File           { return nil }
func (t *memStack) MTU() (int, error)        { return innerMTU, nil }
func (t *memStack) Name() (string, error)    { return "memory", nil }
func (t *memStack) Events() <-chan tun.Event { return t.events }
func (t *memStack) BatchSize() int           { return tunBatch }

func fullAddr(a netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFrom16(a.Addr().As16()), Port: a.Port()}
}
