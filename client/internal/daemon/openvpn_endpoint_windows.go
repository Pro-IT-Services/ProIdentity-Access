//go:build windows

package daemon

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// newMgmtEndpoint listens on a loopback port: openvpn has no unix sockets on
// Windows. Any local process can connect to that, so checkPeer only lets the
// openvpn this service started through.
func newMgmtEndpoint(string) (*mgmtEndpoint, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &mgmtEndpoint{l: l, host: "127.0.0.1", port: strconv.Itoa(l.Addr().(*net.TCPAddr).Port)}, nil
}

func (e *mgmtEndpoint) checkPeer(conn net.Conn, pid int) error {
	local, ok1 := conn.LocalAddr().(*net.TCPAddr)
	remote, ok2 := conn.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return errors.New("not a TCP connection")
	}
	owner, err := tcpPeerPID(local.Port, remote.Port)
	if err != nil {
		return err
	}
	if owner != pid {
		return fmt.Errorf("connection from process %d, expected %d", owner, pid)
	}
	return nil
}

var procGetExtendedTcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

const (
	tcpTableOwnerPIDConnections = 4
	tcpRowWords                 = 6 // state, local addr, local port, remote addr, remote port, pid
)

// tcpPeerPID finds the process owning the client end of a loopback connection
// to serverPort from clientPort.
func tcpPeerPID(serverPort, clientPort int) (int, error) {
	size := uint32(64 << 10)
	for attempt := 0; attempt < 5; attempt++ {
		buf := make([]byte, size)
		ret, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0,
			uintptr(windows.AF_INET), tcpTableOwnerPIDConnections, 0)
		switch windows.Errno(ret) {
		case windows.ERROR_INSUFFICIENT_BUFFER:
			continue // size now holds what's needed
		case 0:
			return findTCPRow(buf[:size], serverPort, clientPort)
		default:
			return 0, fmt.Errorf("GetExtendedTcpTable: %w", windows.Errno(ret))
		}
	}
	return 0, errors.New("GetExtendedTcpTable: table keeps growing")
}

// findTCPRow reads a MIB_TCPTABLE_OWNER_PID. Ports are in network byte order in
// the low 16 bits of their word, addresses in network order.
func findTCPRow(table []byte, serverPort, clientPort int) (int, error) {
	if len(table) < 4 {
		return 0, errors.New("short TCP table")
	}
	count := int(binary.LittleEndian.Uint32(table))
	word := func(row, i int) uint32 {
		return binary.LittleEndian.Uint32(table[4+(row*tcpRowWords+i)*4:])
	}
	if 4+count*tcpRowWords*4 > len(table) {
		return 0, errors.New("short TCP table")
	}
	port := func(w uint32) int { return int(w&0xff)<<8 | int(w>>8&0xff) }
	const loopback = 0x0100007f // 127.0.0.1 read as little endian
	for row := 0; row < count; row++ {
		if word(row, 1) == loopback && port(word(row, 2)) == clientPort &&
			word(row, 3) == loopback && port(word(row, 4)) == serverPort {
			return int(word(row, 5)), nil
		}
	}
	return 0, errors.New("connection not found in the TCP table")
}
