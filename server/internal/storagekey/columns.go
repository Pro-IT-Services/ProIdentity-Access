package storagekey

// Column is a column of the database that holds a secret.
type Column struct {
	purpose string // which subkey encrypts it
	table   string
	name    string
	id      string // the column that names the row
	rows    string // SQL condition, where only some rows hold secrets
	keep    string // assignment that keeps the time of the last change
}

// of names one value, for people. It never has the value in it.
func (c Column) of(row string) string { return c.table + "." + c.name + " of " + row }

const keepUpdated = ", updated_at=updated_at"

// Settings that are secrets.
const (
	PushAPIKey     = "push_auth_api_key"
	PushProtection = "push_auth_protection" // how the API key is used, with the key that signs requests
	ProfileKey     = "openvpn_profile_key"
)

var (
	TOTPSecret        = Column{purpose: "2fa", table: "users", name: "totp_secret", id: "id", keep: keepUpdated}
	TOTPPendingSecret = Column{purpose: "2fa", table: "users", name: "totp_pending_secret", id: "id", keep: keepUpdated}
	// ConfigKey encrypts the profiles that a person stored themselves. It isn't
	// where older versions keep it, see oldConfigKey.
	ConfigKey = Column{purpose: "personal-profiles", table: "user_config_keys", name: "encrypted_key", id: "user_id"}
	// ServerKey is the private key of a WireGuard server.
	ServerKey = Column{purpose: "wireguard-server", table: "wg_servers", name: "private_key", id: "id"}
	// DeviceKey is the server's private key for one registered device.
	DeviceKey        = Column{purpose: "device", table: "installations", name: "server_private_key", id: "id"}
	OpenVPNProfile   = Column{purpose: "assigned-profiles", table: "openvpn_profiles", name: "config_encrypted", id: "id", keep: keepUpdated}
	WireGuardProfile = Column{purpose: "assigned-profiles", table: "wireguard_profiles", name: "config_encrypted", id: "id", keep: keepUpdated}
	// Setting is a secret setting; its row is its name.
	Setting = Column{purpose: "setting", table: "settings", name: "value", id: "key", keep: keepUpdated,
		rows: "`key` IN ('" + PushAPIKey + "', '" + PushProtection + "', '" + ProfileKey + "')"}

	// columns are all of them. A new secret belongs here and in docs/storage-key.md.
	columns = []Column{TOTPSecret, TOTPPendingSecret, ConfigKey, ServerKey, DeviceKey, OpenVPNProfile, WireGuardProfile, Setting}
)

// The check is a known text encrypted with the key, by which a start sees that
// key and database belong together.
var checkColumn = Column{purpose: "check", table: "settings", name: "value", id: "key"}

const (
	checkRow  = "storage_key_check"
	checkText = "this database is encrypted with the storage key"
)
