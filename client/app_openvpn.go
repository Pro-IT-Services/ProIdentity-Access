package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/uuid"

	"wg-client/internal/ipc"
	"wg-client/internal/managed"
	"wg-client/internal/secretstore"
)

// OpenVPNProfileView is the unified profile shape the frontend renders: both
// admin-assigned (fetched from the server) and locally-imported profiles.
type OpenVPNProfileView struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Source string `json:"source"` // "assigned" | "local"
	// AutofillName is what a password manager (RoboForm) matches the login
	// against; the app puts it in the window title while connecting. The
	// admin can set it per profile; otherwise it's the profile name.
	AutofillName     string `json:"autofill_name"`
	RequiresTOTP     bool   `json:"requires_totp"`
	AuthUserPass     bool   `json:"auth_user_pass"`
	DevType          string `json:"dev_type"`
	AllowCustomIP    bool   `json:"allow_custom_ip"`
	CustomIP         string `json:"custom_ip,omitempty"`
	RememberedUser   string `json:"remembered_user,omitempty"`
	HasSavedPassword bool   `json:"has_saved_password"`
	// KeyEncrypted: the profile's private key needs a passphrase (known for
	// imported profiles; for assigned ones the first connect attempt tells).
	KeyEncrypted       bool `json:"key_encrypted"`
	HasSavedPassphrase bool `json:"has_saved_passphrase"`
}

type localOVPNProfile struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	DevType       string `json:"dev_type"`
	AuthUserPass  bool   `json:"auth_user_pass"`
	AllowCustomIP bool   `json:"allow_custom_ip"`
	RequiresTOTP  bool   `json:"requires_totp"`
	KeyEncrypted  bool   `json:"key_encrypted,omitempty"`
}

// secretstore key helpers (config held only for locally-imported profiles).
func ovpnCfgKey(id string) string     { return "openvpn-cfg-" + id }
func ovpnPwKey(id string) string      { return "openvpn-pw-" + id }
func ovpnUserKey(id string) string    { return "openvpn-user-" + id }
func ovpnKeyPassKey(id string) string { return "openvpn-keypass-" + id }

// configKeyEncrypted reports whether a profile carries a passphrase-protected
// private key (PKCS#8 "ENCRYPTED PRIVATE KEY" or legacy PEM "Proc-Type: 4,ENCRYPTED").
func configKeyEncrypted(cfg string) bool {
	return strings.Contains(cfg, "BEGIN ENCRYPTED PRIVATE KEY") || strings.Contains(cfg, "Proc-Type: 4,ENCRYPTED")
}

func localOVPNIndexPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "ProIdentity", "openvpn_local.json"), nil
}

func loadLocalOVPNIndex() []localOVPNProfile {
	path, err := localOVPNIndexPath()
	if err != nil {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []localOVPNProfile
	_ = json.Unmarshal(data, &out)
	return out
}

func saveLocalOVPNIndex(profiles []localOVPNProfile) error {
	path, err := localOVPNIndexPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(profiles, "", "  ")
	return os.WriteFile(path, data, 0600)
}

func hasSecret(key string) bool {
	_, err := secretstore.Get(key)
	return err == nil
}

func rememberedUser(id string) string {
	if data, err := secretstore.Get(ovpnUserKey(id)); err == nil {
		return string(data)
	}
	return ""
}

func autofillName(set, name string) string {
	if s := strings.TrimSpace(set); s != "" {
		return s
	}
	return strings.TrimSpace(name)
}

// ManagedListOpenVPNProfiles returns admin-assigned + locally-imported profiles.
func (a *App) ManagedListOpenVPNProfiles() ([]OpenVPNProfileView, error) {
	views := []OpenVPNProfileView{}

	a.mMu.Lock()
	mc := a.mClient
	a.mMu.Unlock()
	if mc != nil {
		profs, err := mc.ListOpenVPNProfiles()
		a.mMu.Lock()
		switch {
		case a.mClient != mc:
			profs = nil // of an earlier sign-in
		case err == nil:
			a.mLastOVPN = profs
		case managed.IsUnavailable(err):
			profs = a.mLastOVPN // the server being away doesn't mean they're gone
		}
		a.mMu.Unlock()
		if err != nil && !managed.IsUnavailable(err) {
			_ = a.handleManagedAuthError(mc, err) // fall through to local profiles
		}
		for _, p := range profs {
			views = append(views, OpenVPNProfileView{
				ID: p.ID, Name: p.Name, Source: "assigned", AutofillName: autofillName(p.AutofillName, p.Name),
				RequiresTOTP: p.RequiresTOTP, AuthUserPass: p.AuthUserPass,
				DevType: p.DevType, AllowCustomIP: p.AllowCustomIP, CustomIP: p.CustomIP,
				RememberedUser: rememberedUser(p.ID), HasSavedPassword: hasSecret(ovpnPwKey(p.ID)),
				HasSavedPassphrase: hasSecret(ovpnKeyPassKey(p.ID)),
			})
		}
	}

	for _, lp := range loadLocalOVPNIndex() {
		views = append(views, OpenVPNProfileView{
			ID: lp.ID, Name: lp.Name, Source: "local", AutofillName: autofillName("", lp.Name),
			RequiresTOTP: lp.RequiresTOTP, AuthUserPass: lp.AuthUserPass,
			DevType: lp.DevType, AllowCustomIP: lp.AllowCustomIP,
			RememberedUser: rememberedUser(lp.ID), HasSavedPassword: hasSecret(ovpnPwKey(lp.ID)),
			KeyEncrypted: lp.KeyEncrypted, HasSavedPassphrase: hasSecret(ovpnKeyPassKey(lp.ID)),
		})
	}
	return views, nil
}

// ManagedListOpenVPNSessions returns the daemon's live OpenVPN sessions.
func (a *App) ManagedListOpenVPNSessions() ([]ipc.OpenVPNStatus, error) {
	if err := a.ensureConnected(); err != nil {
		return nil, err
	}
	return a.client.ListOpenVPN()
}

// assignedOVPN starts the ID of the connection of an assigned OpenVPN profile in the
// service. The ones a person imported start with "local:".
const assignedOVPN = "assigned:"

// endAssignedOpenVPN ends the connections of assigned OpenVPN profiles that came with
// an earlier sign-in. The service is asked for them, because it goes on with them while
// the app is restarted. The person's own imported ones stay.
func (a *App) endAssignedOpenVPN() {
	sessions, err := a.ManagedListOpenVPNSessions()
	if err != nil {
		log.Printf("list assigned OpenVPN connections to end them: %v", err)
		return
	}
	for _, s := range sessions {
		if !strings.HasPrefix(s.ID, assignedOVPN) || a.ofThisSignIn(s.ID) {
			continue
		}
		if err := a.client.DisconnectOpenVPN(s.ID); err != nil {
			log.Printf("end assigned OpenVPN connection %s: %v", s.ID, err)
		}
	}
}

// ManagedConnectOpenVPN connects an OpenVPN profile. password and
// keyPassphrase may be empty when saved ones should be used; totp is appended
// to the password for profiles flagged requires_totp.
func (a *App) ManagedConnectOpenVPN(id, source, username, password, totp, customIP, keyPassphrase string, remember bool) (*ipc.OpenVPNStatus, error) {
	var cfg, name, devType string
	var requiresTOTP bool
	var mc *managed.Client // the sign-in an assigned profile comes with

	switch source {
	case "local":
		lp, ok := findLocalProfile(id)
		if !ok {
			return nil, errors.New(tr("err.profileNotFound"))
		}
		data, err := secretstore.Get(ovpnCfgKey(id))
		if err != nil {
			return nil, fmt.Errorf("stored profile unavailable: %w", err)
		}
		cfg, name, devType, requiresTOTP = string(data), lp.Name, lp.DevType, lp.RequiresTOTP
	default: // "assigned"
		a.mMu.Lock()
		mc = a.mClient
		a.mMu.Unlock()
		if mc == nil {
			return nil, fmt.Errorf("not logged in")
		}
		var pc *managed.OpenVPNProfileConfig
		err := a.reachServer(mc, func() (err error) {
			pc, err = mc.GetOpenVPNConfig(id)
			return err
		})
		if err != nil {
			if handled := a.handleManagedAuthError(mc, err); handled != nil {
				return nil, handled
			}
			return nil, a.serverErr(err)
		}
		if !a.signedIn(mc) {
			return nil, errNotSignedIn
		}
		cfg, name, devType, requiresTOTP = pc.Config, pc.Name, pc.DevType, pc.RequiresTOTP
		if customIP == "" {
			customIP = pc.CustomIP
		}
	}

	if customIP = strings.TrimSpace(customIP); customIP != "" {
		if ip := net.ParseIP(customIP); ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("the custom address must be an IPv4 address")
		}
	}

	if username == "" {
		username = rememberedUser(id)
	}
	basePassword := password
	if basePassword == "" {
		if data, err := secretstore.Get(ovpnPwKey(id)); err == nil {
			basePassword = string(data)
		}
	}
	finalPassword := basePassword
	if requiresTOTP && strings.TrimSpace(totp) != "" {
		finalPassword = basePassword + strings.TrimSpace(totp)
	}

	passphrase := keyPassphrase
	if passphrase == "" {
		if data, err := secretstore.Get(ovpnKeyPassKey(id)); err == nil {
			passphrase = string(data)
		}
	}

	if remember {
		a.mMu.Lock()
		if mc != nil && a.mClient != mc { // signed out meanwhile, so nothing would delete it
			a.mMu.Unlock()
			return nil, errNotSignedIn
		}
		if username != "" {
			_ = secretstore.Put(ovpnUserKey(id), []byte(username))
		}
		if basePassword != "" {
			_ = secretstore.Put(ovpnPwKey(id), []byte(basePassword))
		}
		if keyPassphrase != "" {
			_ = secretstore.Put(ovpnKeyPassKey(id), []byte(keyPassphrase))
		}
		a.mMu.Unlock()
	}

	if err := a.ensureConnected(); err != nil {
		return nil, err
	}
	sessionID := source + ":" + id
	if mc != nil {
		a.started(mc, sessionID)
	}
	st, err := a.client.ConnectOpenVPN(ipc.OpenVPNConnectParams{
		ID:            sessionID,
		Name:          name,
		Config:        cfg,
		DevType:       devType,
		CustomIP:      customIP,
		Username:      username,
		Password:      finalPassword,
		KeyPassphrase: passphrase,
	})
	if mc != nil && !a.signedIn(mc) { // it ended meanwhile, maybe before the service had this one
		if !a.ofThisSignIn(sessionID) { // the next person's has the same ID
			_ = a.client.DisconnectOpenVPN(sessionID)
		}
		return nil, errNotSignedIn
	}
	return st, err
}

// ManagedDisconnectOpenVPN stops a running OpenVPN session by its session id
// (the "source:id" form returned in OpenVPNStatus.ID).
func (a *App) ManagedDisconnectOpenVPN(sessionID string) error {
	if err := a.ensureConnected(); err != nil {
		return err
	}
	return a.client.DisconnectOpenVPN(sessionID)
}

// ImportOpenVPNProfile stores a user-provided .ovpn locally (config kept in the
// OS keystore). requiresTotp reflects the user's choice for external TOTP.
func (a *App) ImportOpenVPNProfile(name, config string, requiresTotp bool) (*OpenVPNProfileView, error) {
	name = strings.TrimSpace(name)
	if name == "" || strings.TrimSpace(config) == "" {
		return nil, errors.New(tr("err.nameConfigRequired"))
	}
	devType, authUserPass := detectOVPNMeta(config)
	id := uuid.New().String()

	if err := secretstore.Put(ovpnCfgKey(id), []byte(config)); err != nil {
		return nil, fmt.Errorf("store profile: %w", err)
	}
	lp := localOVPNProfile{
		ID: id, Name: name, DevType: devType, AuthUserPass: authUserPass,
		AllowCustomIP: devType == "tap", RequiresTOTP: requiresTotp,
		KeyEncrypted: configKeyEncrypted(config),
	}
	profiles := append(loadLocalOVPNIndex(), lp)
	if err := saveLocalOVPNIndex(profiles); err != nil {
		_ = secretstore.Delete(ovpnCfgKey(id))
		return nil, err
	}
	return &OpenVPNProfileView{
		ID: id, Name: name, Source: "local", AutofillName: autofillName("", name), RequiresTOTP: requiresTotp,
		AuthUserPass: authUserPass, DevType: devType, AllowCustomIP: lp.AllowCustomIP,
		KeyEncrypted: lp.KeyEncrypted,
	}, nil
}

// DeleteLocalOpenVPNProfile removes a locally-imported profile and its secrets.
func (a *App) DeleteLocalOpenVPNProfile(id string) error {
	profiles := loadLocalOVPNIndex()
	out := profiles[:0]
	found := false
	for _, p := range profiles {
		if p.ID == id {
			found = true
			continue
		}
		out = append(out, p)
	}
	if !found {
		return errors.New(tr("err.profileNotFound"))
	}
	if err := a.ForgetOpenVPNPassword(id); err != nil { // without the profile nobody could any more
		return err
	}
	_ = secretstore.Delete(ovpnCfgKey(id))
	return saveLocalOVPNIndex(out)
}

// ForgetOpenVPNPassword clears a saved password/username/key passphrase for a profile.
func (a *App) ForgetOpenVPNPassword(id string) error {
	return errors.Join(
		secretstore.Delete(ovpnPwKey(id)),
		secretstore.Delete(ovpnUserKey(id)),
		secretstore.Delete(ovpnKeyPassKey(id)),
	)
}

// forgetAssignedPasswords deletes what was saved to connect assigned profiles. It goes
// by what is stored, as a profile may not be on the list any more. One that the person
// imported is told by its configuration, which is stored too: its password stays.
func forgetAssignedPasswords() {
	names, err := secretstore.Names()
	failed := []error{err}
	for _, name := range names {
		for _, saved := range []string{ovpnPwKey(""), ovpnUserKey(""), ovpnKeyPassKey("")} {
			id, ok := strings.CutPrefix(name, saved)
			id, _, _ = strings.Cut(id, ".") // a part of a long one, on macOS
			if ok && !slices.Contains(names, ovpnCfgKey(id)) {
				failed = append(failed, secretstore.Delete(name))
			}
		}
	}
	if err := errors.Join(failed...); err != nil {
		log.Printf("delete the passwords of assigned profiles: %v", err)
	}
}

func findLocalProfile(id string) (localOVPNProfile, bool) {
	for _, p := range loadLocalOVPNIndex() {
		if p.ID == id {
			return p, true
		}
	}
	return localOVPNProfile{}, false
}

// detectOVPNMeta extracts dev type (tun/tap) and auth-user-pass presence from a
// .ovpn config. A "dev-type" directive overrides the "dev" inference.
func detectOVPNMeta(cfg string) (devType string, authUserPass bool) {
	devType = "tun"
	var fromDev, fromType string
	for _, raw := range strings.Split(cfg, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "<") {
			continue
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "dev":
			if len(f) > 1 {
				v := strings.ToLower(f[1])
				if strings.HasPrefix(v, "tap") {
					fromDev = "tap"
				} else if strings.HasPrefix(v, "tun") {
					fromDev = "tun"
				}
			}
		case "dev-type":
			if len(f) > 1 {
				if v := strings.ToLower(f[1]); v == "tap" || v == "tun" {
					fromType = v
				}
			}
		case "auth-user-pass":
			authUserPass = true
		}
	}
	switch {
	case fromType != "":
		devType = fromType
	case fromDev != "":
		devType = fromDev
	}
	return devType, authUserPass
}
