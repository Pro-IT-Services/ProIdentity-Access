//go:build windows

package localnet

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ICMP echo through iphlpapi (IcmpSendEcho / Icmp6SendEcho2), which works
// without administrator rights.
var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmp6CreateFile = iphlpapi.NewProc("Icmp6CreateFile")
	procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
	procIcmp6SendEcho2  = iphlpapi.NewProc("Icmp6SendEcho2")
)

var pingPayload = []byte("proidentity-localnet-probe")

const (
	ipSuccess = 0
	// sizeof(ICMP_ECHO_REPLY) on 64-bit Windows; ICMPV6_ECHO_REPLY is 36.
	replyBufSize = 512
)

func ping(ctx context.Context, addr netip.Addr, timeout time.Duration) error {
	if dl, ok := ctx.Deadline(); ok {
		if left := time.Until(dl); left < timeout {
			timeout = left
		}
	}
	if timeout <= 0 {
		return context.DeadlineExceeded
	}
	ms := uint32(timeout / time.Millisecond)
	// IcmpSendEcho blocks; run it aside so a cancelled ctx returns at once.
	res := make(chan error, 1)
	go func() {
		if addr.Is4() {
			res <- ping4(addr, ms)
		} else {
			res <- ping6(addr, ms)
		}
	}()
	select {
	case err := <-res:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func ping4(addr netip.Addr, timeoutMs uint32) error {
	if err := procIcmpSendEcho.Find(); err != nil {
		return ErrPingUnsupported
	}
	h, _, err := procIcmpCreateFile.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return err
	}
	defer procIcmpCloseHandle.Call(h)

	ip := addr.As4()
	dst := binary.LittleEndian.Uint32(ip[:]) // IPAddr: network byte order in memory
	reply := make([]byte, replyBufSize)
	n, _, callErr := procIcmpSendEcho.Call(h, uintptr(dst),
		uintptr(unsafe.Pointer(&pingPayload[0])), uintptr(len(pingPayload)), 0,
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeoutMs))
	if n == 0 {
		return callErr
	}
	// ICMP_ECHO_REPLY: Address (4), Status (4), ...
	from := netip.AddrFrom4([4]byte(reply[0:4]))
	if status := binary.LittleEndian.Uint32(reply[4:8]); status != ipSuccess || from != addr {
		return errors.New("no echo reply")
	}
	return nil
}

func ping6(addr netip.Addr, timeoutMs uint32) error {
	if err := procIcmp6SendEcho2.Find(); err != nil {
		return ErrPingUnsupported
	}
	h, _, err := procIcmp6CreateFile.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return err
	}
	defer procIcmpCloseHandle.Call(h)

	src := windows.RawSockaddrInet6{Family: windows.AF_INET6} // any
	dst := windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: addr.As16()}
	reply := make([]byte, replyBufSize)
	n, _, callErr := procIcmp6SendEcho2.Call(h, 0, 0, 0,
		uintptr(unsafe.Pointer(&src)), uintptr(unsafe.Pointer(&dst)),
		uintptr(unsafe.Pointer(&pingPayload[0])), uintptr(len(pingPayload)), 0,
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeoutMs))
	if n == 0 {
		return callErr
	}
	// ICMPV6_ECHO_REPLY: IPV6_ADDRESS_EX (packed, 26 bytes: port 2, flowinfo
	// 4, addr 16, scope 4), padding to 28, Status (4), RoundTripTime (4).
	from := netip.AddrFrom16([16]byte(reply[6:22]))
	if status := binary.LittleEndian.Uint32(reply[28:32]); status != ipSuccess || from != addr {
		return errors.New("no echo reply")
	}
	return nil
}
