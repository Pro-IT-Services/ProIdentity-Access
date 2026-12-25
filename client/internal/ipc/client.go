package ipc

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// authTimeout is how long the service may take to accept the token. (A variable
// for tests.)
var authTimeout = 5 * time.Second

// Client connects to the daemon IPC socket and sends RPC calls.
type Client struct {
	// Dial opens a connection to the service. Tests replace it.
	Dial func() (net.Conn, error)
	// readToken returns the token that old services ask for.
	readToken func() (string, error)

	mu   sync.Mutex
	conn net.Conn

	pendingMu sync.Mutex
	pending   map[int]chan *Response

	nextID  atomic.Int32
	eventCh chan Event
}

// NewClient creates a new IPC client (not yet connected).
func NewClient() *Client {
	return &Client{
		Dial:      Dial,
		readToken: ReadToken,
		eventCh:   make(chan Event, 64),
	}
}

// Connect dials the daemon socket and performs the token handshake.
// Safe to call multiple times: opened is true only when this call made a new
// connection.
func (c *Client) Connect() (opened bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn != nil {
		return false, nil
	}

	conn, err := c.Dial()
	if err != nil {
		return false, fmt.Errorf("connect to daemon: %w", err)
	}

	// Send auth token if one is present on disk.
	if token, err := c.readToken(); err == nil && token != "" {
		// Everything else of this client waits for this call, even closing it.
		_ = conn.SetDeadline(time.Now().Add(authTimeout))
		if _, err := fmt.Fprintf(conn, "AUTH %s\n", token); err != nil {
			conn.Close()
			return false, fmt.Errorf("send auth token: %w", err)
		}
		// Read server OK / DENIED.
		buf := make([]byte, 8)
		n, _ := conn.Read(buf)
		if string(buf[:n]) != "OK\n" {
			conn.Close()
			return false, fmt.Errorf("daemon rejected auth token")
		}
		_ = conn.SetDeadline(time.Time{})
	}

	c.conn = conn
	c.pending = make(map[int]chan *Response)
	go c.readerLoop(conn)
	return true, nil
}

// Close disconnects from the daemon.
func (c *Client) Close() {
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
}

// IsConnected reports whether the client has an active connection.
func (c *Client) IsConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil
}

// Events returns the channel on which server-pushed events are delivered.
func (c *Client) Events() <-chan Event { return c.eventCh }

// --- RPC methods ---

func (c *Client) ListTunnels() ([]TunnelInfo, error) {
	var result []TunnelInfo
	return result, c.call(MethodListTunnels, nil, &result)
}

func (c *Client) ImportTunnel(name, configContent string) (*TunnelInfo, error) {
	var result TunnelInfo
	return &result, c.call(MethodImportTunnel, ImportParams{Name: name, ConfigContent: configContent}, &result)
}

// ImportEphemeralTunnel imports a tunnel without saving it to disk.
// Used for managed VPN sessions that must not survive a daemon restart.
func (c *Client) ImportEphemeralTunnel(name, configContent string) (*TunnelInfo, error) {
	var result TunnelInfo
	return &result, c.call(MethodImportEphemeral, ImportParams{Name: name, ConfigContent: configContent}, &result)
}

// ExportTunnel returns a saved tunnel as it can be imported again, with its keys.
func (c *Client) ExportTunnel(id string) (*ImportParams, error) {
	var result ImportParams
	return &result, c.call(MethodExportTunnel, TunnelIDParam{ID: id}, &result)
}

func (c *Client) DeleteTunnel(id string) error {
	return c.call(MethodDeleteTunnel, TunnelIDParam{ID: id}, nil)
}

func (c *Client) ConnectTunnel(id string) error {
	return c.call(MethodConnectTunnel, TunnelIDParam{ID: id}, nil)
}

func (c *Client) DisconnectTunnel(id string) error {
	return c.call(MethodDisconnect, TunnelIDParam{ID: id}, nil)
}

func (c *Client) GetStats(id string) (*StatsInfo, error) {
	var result StatsInfo
	return &result, c.call(MethodGetStats, TunnelIDParam{ID: id}, &result)
}

func (c *Client) DaemonStatus() (*StatusResult, error) {
	var result StatusResult
	return &result, c.call(MethodDaemonStatus, nil, &result)
}

func (c *Client) SetEncryptionKey(key []byte) error {
	return c.call(MethodSetEncryptionKey, SetEncryptionKeyParams{Key: key}, nil)
}

func (c *Client) ConnectOpenVPN(p OpenVPNConnectParams) (*OpenVPNStatus, error) {
	var result OpenVPNStatus
	return &result, c.call(MethodConnectOpenVPN, p, &result)
}

func (c *Client) DisconnectOpenVPN(id string) error {
	return c.call(MethodDisconnectOpenVPN, TunnelIDParam{ID: id}, nil)
}

func (c *Client) ListOpenVPN() ([]OpenVPNStatus, error) {
	var result []OpenVPNStatus
	return result, c.call(MethodListOpenVPN, nil, &result)
}

// --- internal ---

// readerLoop is the single goroutine that reads all incoming data.
// It dispatches responses to pending call channels and events to eventCh.
// CheckUpdate asks the daemon to look for a newer client on serverURL.
func (c *Client) CheckUpdate(serverURL string) (*UpdateState, error) {
	var st UpdateState
	return &st, c.call(MethodUpdateCheck, UpdateParams{ServerURL: serverURL}, &st)
}

// InstallUpdate asks the daemon to download, verify and install the update.
// It returns once the install has started; progress arrives as update.state events.
func (c *Client) InstallUpdate(serverURL string) error {
	return c.call(MethodUpdateInstall, UpdateParams{ServerURL: serverURL}, nil)
}

// SnoozeUpdate records "Later" for version for the calling user, so the
// service doesn't reopen the app to offer it again for a while.
func (c *Client) SnoozeUpdate(version string) error {
	return c.call(MethodUpdateSnooze, UpdateParams{Version: version}, nil)
}

// UpdateStatus returns the daemon's current update state.
func (c *Client) UpdateStatus() (*UpdateState, error) {
	var st UpdateState
	return &st, c.call(MethodUpdateStatus, nil, &st)
}

func (c *Client) readerLoop(conn net.Conn) {
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)

	for scanner.Scan() {
		line := scanner.Bytes()

		// Peek at the message type
		var peek struct {
			Type string `json:"type"`
			ID   *int   `json:"id"`
		}
		if err := json.Unmarshal(line, &peek); err != nil {
			continue
		}

		if peek.Type != "" {
			// Server-pushed event
			var evt Event
			if err := json.Unmarshal(line, &evt); err == nil {
				select {
				case c.eventCh <- evt:
				default:
				}
			}
			continue
		}

		if peek.ID != nil {
			// Response to a pending call
			var resp Response
			if err := json.Unmarshal(line, &resp); err != nil {
				continue
			}
			c.pendingMu.Lock()
			ch, ok := c.pending[*peek.ID]
			if ok {
				delete(c.pending, *peek.ID)
			}
			c.pendingMu.Unlock()

			if ok {
				ch <- &resp
			}
		}
	}

	// Connection dropped — fail all pending calls
	c.mu.Lock()
	c.conn = nil
	c.mu.Unlock()

	c.pendingMu.Lock()
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
	c.pendingMu.Unlock()
}

func (c *Client) call(method string, params, result interface{}) error {
	id := int(c.nextID.Add(1))
	ch := make(chan *Response, 1)

	c.mu.Lock()
	if c.conn == nil {
		c.mu.Unlock()
		return fmt.Errorf("not connected to daemon")
	}

	// Register before writing to avoid missing a fast response
	c.pendingMu.Lock()
	c.pending[id] = ch
	c.pendingMu.Unlock()

	req := Request{Method: method, ID: id}
	if params != nil {
		data, err := json.Marshal(params)
		if err != nil {
			c.mu.Unlock()
			c.removePending(id)
			return err
		}
		req.Params = data
	}
	data, err := json.Marshal(req)
	if err != nil {
		c.mu.Unlock()
		c.removePending(id)
		return err
	}
	data = append(data, '\n')
	_, err = c.conn.Write(data)
	c.mu.Unlock()

	if err != nil {
		c.removePending(id)
		return fmt.Errorf("write request: %w", err)
	}

	// Wait for response from the single reader goroutine
	resp, ok := <-ch
	if !ok {
		return fmt.Errorf("connection closed while waiting for response")
	}
	if resp.Error != nil {
		return resp.Error
	}
	if result != nil && resp.Result != nil {
		return json.Unmarshal(resp.Result, result)
	}
	return nil
}

func (c *Client) removePending(id int) {
	c.pendingMu.Lock()
	delete(c.pending, id)
	c.pendingMu.Unlock()
}
