package ipc

import (
	"encoding/json"
	"errors"
)

// --- JSON-RPC 2.0 transport types ---

// Request is a JSON-RPC request sent from the GUI to the daemon.
type Request struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
	ID     int             `json:"id"`
}

// Response is a JSON-RPC response sent from the daemon to the GUI.
type Response struct {
	Result json.RawMessage `json:"result,omitempty"`
	Error  *RPCError       `json:"error,omitempty"`
	ID     int             `json:"id"`
}

// RPCError represents an error in a JSON-RPC response.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string { return e.Message }

// ErrNotSaved: the service couldn't write a profile to disk, so it doesn't have it.
// The app knows it by its text, and says it in the person's language.
var ErrNotSaved = errors.New("the profile couldn't be written to disk")

// ErrNotDeleted: the service couldn't delete a profile's file, so it still has the
// profile. The app knows it by its text too.
var ErrNotDeleted = errors.New("the profile's file couldn't be deleted")

// Event is a server-sent event pushed to connected GUI clients.
type Event struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
	// Only is the one user (ID) this is for, if not everyone it concerns.
	Only string `json:"-"`
}

// --- Domain types shared between daemon and GUI ---

// TunnelStatus represents the state of a WireGuard tunnel.
type TunnelStatus string

const (
	StatusDisconnected TunnelStatus = "disconnected"
	StatusConnecting   TunnelStatus = "connecting"
	StatusConnected    TunnelStatus = "connected"
	StatusError        TunnelStatus = "error"
)

// TunnelInfo is the tunnel representation sent to UI clients.
type TunnelInfo struct {
	ID         string       `json:"id"`
	OwnerID    string       `json:"owner_id,omitempty"`
	Name       string       `json:"name"`
	Status     TunnelStatus `json:"status"`
	Addresses  []string     `json:"addresses"`
	DNS        []string     `json:"dns"`
	MTU        int          `json:"mtu"`
	ListenPort int          `json:"listen_port"`
	PrivateKey string       `json:"private_key,omitempty"` // always empty for UI responses
	Peers      []PeerInfo   `json:"peers"`
	Error      string       `json:"error,omitempty"`
	IsManaged  bool         `json:"is_managed,omitempty"` // true for managed VPN session tunnels
	Ephemeral  bool         `json:"ephemeral,omitempty"`  // one-time session tunnel, never on disk
}

// PeerInfo is the peer representation sent to UI clients.
type PeerInfo struct {
	PublicKey           string   `json:"public_key,omitempty"` // always empty for UI responses
	Endpoint            string   `json:"endpoint"`
	AllowedIPs          []string `json:"allowed_ips"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
}

// StatsInfo holds runtime statistics for a connected tunnel.
type StatsInfo struct {
	TunnelID      string `json:"tunnel_id"`
	OwnerID       string `json:"owner_id,omitempty"`
	RxBytes       int64  `json:"rx_bytes"`
	TxBytes       int64  `json:"tx_bytes"`
	LastHandshake int64  `json:"last_handshake"` // Unix timestamp seconds
}

// OpenVPNStatus is the OpenVPN session representation sent to UI clients.
type OpenVPNStatus struct {
	ID      string       `json:"id"`
	OwnerID string       `json:"owner_id,omitempty"`
	Name    string       `json:"name"`
	Status  TunnelStatus `json:"status"`
	DevType string       `json:"dev_type"` // "tun" or "tap"
	IP      string       `json:"ip,omitempty"`
	RxBytes int64        `json:"rx_bytes"`
	TxBytes int64        `json:"tx_bytes"`
	Error   string       `json:"error,omitempty"`
	// ErrorCode marks errors the UI reacts to: "key_passphrase_required",
	// "key_passphrase_wrong".
	ErrorCode string `json:"error_code,omitempty"`
	// Details for the "connected now" view.
	Remote      string   `json:"remote,omitempty"`       // server address:port it connects to
	Networks    []string `json:"networks,omitempty"`     // networks routed through it ("all traffic" for a full tunnel)
	ConnectedAt int64    `json:"connected_at,omitempty"` // unix seconds
}

// --- Method parameter / result types ---

type ImportParams struct {
	Name          string `json:"name"`
	ConfigContent string `json:"config_content"`
}

// OpenVPNConnectParams carries everything the daemon needs to launch an OpenVPN
// session. Password already has any external TOTP appended by the caller.
type OpenVPNConnectParams struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Config   string `json:"config"`   // raw .ovpn text
	DevType  string `json:"dev_type"` // "tun" or "tap"
	CustomIP string `json:"custom_ip,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// KeyPassphrase unlocks an encrypted private key in the profile.
	KeyPassphrase string `json:"key_passphrase,omitempty"`
}

type SetEncryptionKeyParams struct {
	Key []byte `json:"key"` // 32-byte AES-256 key, JSON-encoded as base64
}

type TunnelIDParam struct {
	ID string `json:"id"`
}

type StatusResult struct {
	DaemonVersion string `json:"daemon_version"`
	Running       bool   `json:"running"`
}

// UpdateState is the daemon's client-update status. The daemon downloads,
// verifies and installs updates itself (it runs as LocalSystem / root), so
// users without admin rights can update.
type UpdateState struct {
	// idle, checking, up_to_date, available, downloading, installing, failed,
	// system_too_old (LatestVersion needs a newer system than this one)
	State          string `json:"state"`
	Supported      bool   `json:"supported"`
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version,omitempty"`
	Mandatory      bool   `json:"mandatory,omitempty"`
	Notes          string `json:"notes,omitempty"`
	Progress       int    `json:"progress,omitempty"` // 0–100 while downloading
	Error          string `json:"error,omitempty"`
	// NeedsSystem is what a version that's too new for this system needs: "macOS 13".
	NeedsSystem string `json:"needs_system,omitempty"`
	// Warning says what keeps updates from this computer although no check failed.
	Warning string `json:"warning,omitempty"`
	// OldInfo is the date (RFC 3339) of the last signed information from the user's
	// server, if that's long ago. Only in answers, events go to all users.
	OldInfo string `json:"old_info,omitempty"`
}

// Texts in UpdateState and in errors that the app shows in the user's language.
const (
	UpdateUnknownKey  = "This update is signed with a key this app doesn't know. Ask your administrator."
	UpdateKeysDamaged = "The list of release keys on this computer is damaged. Updates wait until the server sends it again. Ask your administrator."
)

// UpdateParams names the management server that publishes client updates.
type UpdateParams struct {
	ServerURL string `json:"server_url,omitempty"`
	Version   string `json:"version,omitempty"` // update.snooze
}

// Event type constants
const (
	EventTunnelChanged  = "tunnel.changed"  // payload: TunnelInfo
	EventStatsUpdate    = "stats.update"    // payload: StatsInfo
	EventOpenVPNChanged = "openvpn.changed" // payload: OpenVPNStatus
	EventUpdateState    = "update.state"    // payload: UpdateState (visible to every user)
)

// RPC method names
const (
	MethodListTunnels      = "tunnel.list"
	MethodImportTunnel     = "tunnel.import"
	MethodImportEphemeral  = "tunnel.import_ephemeral" // import without persisting to disk
	MethodExportTunnel     = "tunnel.export"           // params: TunnelIDParam → ImportParams, with the keys
	MethodDeleteTunnel     = "tunnel.delete"
	MethodConnectTunnel    = "tunnel.connect"
	MethodDisconnect       = "tunnel.disconnect"
	MethodGetStats         = "tunnel.stats"
	MethodDaemonStatus     = "daemon.status"
	MethodSetEncryptionKey = "daemon.set_encryption_key"

	MethodConnectOpenVPN    = "openvpn.connect"
	MethodDisconnectOpenVPN = "openvpn.disconnect"
	MethodListOpenVPN       = "openvpn.list"

	MethodUpdateCheck   = "update.check"   // params: UpdateParams → UpdateState
	MethodUpdateInstall = "update.install" // params: UpdateParams; installs with system rights
	MethodUpdateStatus  = "update.status"  // → UpdateState
	MethodUpdateSnooze  = "update.snooze"  // params: UpdateParams{Version}; "Later" for this user
)

// Error codes
const (
	ErrCodeInternal    = -32603
	ErrCodeNotFound    = -32001
	ErrCodeBadParams   = -32602
	ErrCodeTunnelError = -32002
	ErrCodeForbidden   = -32003
)
