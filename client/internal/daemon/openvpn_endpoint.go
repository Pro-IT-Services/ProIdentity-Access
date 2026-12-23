package daemon

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// mgmtAcceptTimeout bounds the wait for a started openvpn to connect back.
const mgmtAcceptTimeout = 15 * time.Second

// errMgmtEndpointClosed: openvpn ended (or was stopped) before connecting. What
// it said on the way out is the explanation, and this has nothing to add.
var errMgmtEndpointClosed = errors.New("management channel closed")

// mgmtEndpoint is the listener openvpn's management channel connects back to
// (--management-client). This service holds it from before openvpn starts, so
// there's never a moment when another process could take the address, and it
// never connects to something that may not be openvpn.
type mgmtEndpoint struct {
	l          net.Listener
	host, port string // openvpn's --management arguments
	closeOnce  sync.Once
	timedOut   atomic.Bool
}

func (e *mgmtEndpoint) close() {
	e.closeOnce.Do(func() { e.l.Close() })
}

// accept returns openvpn's connection, refusing any from another process. The
// listener closes either way: only one connection is ever expected.
func (e *mgmtEndpoint) accept(pid int, timeout time.Duration) (net.Conn, error) {
	timer := time.AfterFunc(timeout, func() {
		e.timedOut.Store(true)
		e.close()
	})
	defer timer.Stop()
	defer e.close()
	for {
		conn, err := e.l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				if e.timedOut.Load() {
					return nil, fmt.Errorf("openvpn did not connect within %s", timeout)
				}
				return nil, errMgmtEndpointClosed
			}
			return nil, err
		}
		if err := e.checkPeer(conn, pid); err != nil {
			conn.Close()
			continue
		}
		return conn, nil
	}
}
