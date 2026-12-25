package api

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/go-chi/chi/v5"

	"proidentity/internal/audit"
	"proidentity/internal/devcrypto"
	ovpn "proidentity/internal/openvpn"
	"proidentity/internal/storagekey"
)

const (
	maxOVPNNameBytes   = 255
	maxOVPNConfigBytes = 512 << 10 // 512 KiB — .ovpn with inline certs is small
	profileKeySetting  = storagekey.ProfileKey
)

// openvpnProfileKey returns the 32-byte key used to encrypt profile configs at
// rest. It prefers PROIDENTITY_PROFILE_KEY (base64 of 32 bytes); otherwise it
// uses a key persisted in the settings table, generating and storing one on
// first use so dev/self-host deployments work without extra configuration.
func (s *Server) openvpnProfileKey() ([]byte, error) {
	if v := strings.TrimSpace(os.Getenv("PROIDENTITY_PROFILE_KEY")); v != "" {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("PROIDENTITY_PROFILE_KEY must be base64 of 32 bytes")
		}
		return b, nil
	}

	stored, err := s.secretSetting(profileKeySetting)
	if err != nil {
		// Never make a new key because of a database hiccup: that would replace
		// the one every stored profile is encrypted with.
		return nil, fmt.Errorf("read profile key: %w", err)
	}
	if stored != "" {
		return decodeProfileKey(stored)
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	sealed, err := s.key.Seal(storagekey.Setting, profileKeySetting, []byte(base64.StdEncoding.EncodeToString(key)))
	if err != nil {
		return nil, err
	}
	// Only fills in a missing key, and whoever gets there first wins.
	if _, err := s.db.Exec(
		"INSERT INTO settings (`key`,`value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value`=IF(`value`='', VALUES(`value`), `value`)",
		profileKeySetting, sealed,
	); err != nil {
		return nil, err
	}
	if stored, err = s.secretSetting(profileKeySetting); err != nil {
		return nil, fmt.Errorf("read profile key: %w", err)
	}
	return decodeProfileKey(stored)
}

func decodeProfileKey(stored string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(stored)
	if err != nil || len(b) != 32 {
		return nil, errors.New("the stored OpenVPN profile key is not valid; restore it from a backup")
	}
	return b, nil
}

// encryptProfile encrypts a raw .ovpn config, binding it to the profile id (AAD).
// The storage key goes around that: it binds the profile to its table too, and
// the profile key alone, which is in the database, opens nothing.
func (s *Server) encryptProfile(column storagekey.Column, profileID, plaintext string) ([]byte, error) {
	key, err := s.openvpnProfileKey()
	if err != nil {
		return nil, err
	}
	ct, err := devcrypto.Encrypt(key, []byte(plaintext), []byte(profileID))
	if err != nil {
		return nil, err
	}
	stored, err := s.key.Seal(column, profileID, []byte(ct))
	return []byte(stored), err
}

// decryptProfile reverses encryptProfile.
func (s *Server) decryptProfile(column storagekey.Column, profileID string, blob []byte) (string, error) {
	plain, err := s.openProfile(column, profileID, blob)
	if err != nil {
		log.Printf("assigned profile: %v", err)
		return "", err
	}
	return string(plain), nil
}

func (s *Server) openProfile(column storagekey.Column, profileID string, blob []byte) ([]byte, error) {
	ct, err := s.key.Open(column, profileID, string(blob))
	if err != nil {
		return nil, err
	}
	key, err := s.openvpnProfileKey()
	if err != nil {
		return nil, err
	}
	return devcrypto.Decrypt(key, string(ct), []byte(profileID))
}

// openvpnProfileMeta is the metadata clients see for an assigned profile.
type openvpnProfileMeta struct {
	ID            string  `db:"id"              json:"id"`
	Name          string  `db:"name"            json:"name"`
	AutofillName  *string `db:"autofill_name"   json:"autofill_name,omitempty"`
	Description   *string `db:"description"     json:"description,omitempty"`
	RequiresTOTP  bool    `db:"requires_totp"   json:"requires_totp"`
	AuthUserPass  bool    `db:"auth_user_pass"  json:"auth_user_pass"`
	DevType       string  `db:"dev_type"        json:"dev_type"`
	AllowCustomIP bool    `db:"allow_custom_ip" json:"allow_custom_ip"`
	CustomIP      *string `db:"custom_ip"       json:"custom_ip,omitempty"`
}

// GET /api/v1/openvpn/profiles — profiles assigned to the current user.
func (s *Server) handleListOpenVPNProfiles(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	rows := []openvpnProfileMeta{}
	err := s.db.Select(&rows, `
		SELECT p.id, p.name, p.autofill_name, p.description, p.requires_totp, p.auth_user_pass,
		       p.dev_type, p.allow_custom_ip, a.custom_ip
		FROM openvpn_profiles p
		JOIN openvpn_profile_assignments a ON a.profile_id = p.id
		WHERE a.user_id = ?
		ORDER BY p.name`, claims.UserID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, rows)
}

// GET /api/v1/openvpn/profiles/{id}/config — decrypted .ovpn for an assigned
// profile. Ownership is enforced by the assignment join.
func (s *Server) handleDownloadOpenVPNProfile(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	id := chi.URLParam(r, "id")

	var row struct {
		openvpnProfileMeta
		ConfigEncrypted []byte `db:"config_encrypted"`
	}
	err := s.db.QueryRowx(`
		SELECT p.id, p.name, p.autofill_name, p.description, p.requires_totp, p.auth_user_pass,
		       p.dev_type, p.allow_custom_ip, a.custom_ip, p.config_encrypted
		FROM openvpn_profiles p
		JOIN openvpn_profile_assignments a ON a.profile_id = p.id
		WHERE p.id = ? AND a.user_id = ?`, id, claims.UserID).StructScan(&row)
	if err != nil {
		jsonError(w, http.StatusNotFound, "profile not found")
		return
	}

	config, err := s.decryptProfile(storagekey.OpenVPNProfile, row.ID, row.ConfigEncrypted)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "profile decrypt failed")
		return
	}
	// Stored before this option was refused: say so instead of handing it out.
	if errors.Is(ovpn.Check(config), ovpn.ErrMachineCertificate) {
		jsonError(w, http.StatusUnprocessableEntity, "this profile uses the computer's own certificates, which isn't allowed any more; ask your administrator to update it")
		return
	}
	// Written here, as reads aren't logged by themselves.
	s.audit.Log(audit.Entry{
		ActorUserID: claims.UserID, ActorUsername: claims.Username,
		Method: r.Method, Path: r.URL.Path,
		Action:     "openvpn.config.download",
		TargetType: "openvpn_profile", TargetID: row.ID, TargetLabel: row.Name,
		StatusCode: http.StatusOK, Success: true,
		IP: remoteAddr(r), UserAgent: r.UserAgent(),
		Detail: map[string]string{"device": s.deviceName(r.Header.Get("X-Device-ID"))},
	})

	jsonOK(w, map[string]any{
		"id":              row.ID,
		"name":            row.Name,
		"config":          config,
		"requires_totp":   row.RequiresTOTP,
		"auth_user_pass":  row.AuthUserPass,
		"dev_type":        row.DevType,
		"allow_custom_ip": row.AllowCustomIP,
		"custom_ip":       row.CustomIP,
	})
}
