package api

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/api/admin"
	"proidentity/internal/storagekey"
)

const (
	maxConfigNameBytes   = 128
	maxStoredConfigBytes = 256 << 10

	// A user's own stored profiles: generous for real use, but the table can't
	// be filled by one account.
	maxUserConfigs      = 50
	maxUserConfigsBytes = 5 << 20

	configKeySize = 32
)

// GET /api/v1/user/config-key
// Returns the user's 32-byte config encryption key (base64), made on the first call.
func (s *Server) handleGetConfigKey(w http.ResponseWriter, r *http.Request) {
	key, err := s.configKey(claimsFrom(r).UserID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "stored profiles: key: "+err.Error())
		return
	}
	jsonOK(w, map[string]string{
		"key": base64.StdEncoding.EncodeToString(key),
	})
}

// configKey reads the key of a person's stored profiles. A new key makes every
// profile stored so far unreadable, so one is made only when the person has none,
// never because it couldn't be read, and only one of two devices asking for the
// first time makes it.
func (s *Server) configKey(userID string) ([]byte, error) {
	if key, err := s.storedConfigKey(s.db, userID); key != nil || err != nil {
		return key, err
	}

	tx, err := s.db.Beginx()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var locked string
	if err := tx.Get(&locked, "SELECT id FROM users WHERE id=? FOR UPDATE", userID); err != nil {
		return nil, err
	}
	if key, err := s.storedConfigKey(tx, userID); key != nil || err != nil { // another device was faster
		return key, err
	}
	key := make([]byte, configKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	sealed, err := s.key.Seal(storagekey.ConfigKey, userID, key)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec("INSERT INTO user_config_keys (user_id, encrypted_key) VALUES (?, ?)", userID, sealed); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return key, nil
}

// storedConfigKey returns nil when a person has no key yet. A readable one that an
// older version made in users.config_key isn't used, but it isn't "no key" either:
// profiles may be stored with it, and "storage-key encrypt" takes it over.
func (s *Server) storedConfigKey(q sqlx.Queryer, userID string) ([]byte, error) {
	var row struct {
		Stored *string `db:"encrypted_key"`
		Old    []byte  `db:"config_key"`
	}
	if err := sqlx.Get(q, &row, "SELECT k.encrypted_key, u.config_key FROM users u LEFT JOIN user_config_keys k ON k.user_id=u.id WHERE u.id=?", userID); err != nil {
		return nil, err
	}
	if row.Stored == nil {
		if len(row.Old) > 0 {
			return nil, fmt.Errorf("users.config_key of %s %w", userID, storagekey.ErrReadable)
		}
		return nil, nil
	}
	key, err := s.key.Open(storagekey.ConfigKey, userID, *row.Stored)
	if err == nil && len(key) != configKeySize {
		err = errors.New("the stored key is damaged")
	}
	return key, err
}

// GET /api/v1/user/configs
// Lists all config records for the authenticated user (metadata only, no content).
func (s *Server) handleListUserConfigs(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)

	rows, err := s.db.Queryx(
		"SELECT id, name, created_at FROM user_configs WHERE user_id=? ORDER BY created_at DESC",
		claims.UserID,
	)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()

	type configMeta struct {
		ID        string `db:"id"        json:"id"`
		Name      string `db:"name"      json:"name"`
		CreatedAt string `db:"created_at" json:"created_at"`
	}
	var configs []configMeta
	for rows.Next() {
		var c configMeta
		if err := rows.StructScan(&c); err != nil {
			jsonError(w, http.StatusInternalServerError, err.Error())
			return
		}
		configs = append(configs, c)
	}
	// Never a part of the list: the apps take what is missing as deleted and end
	// a running connection of it.
	if err := rows.Err(); err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if configs == nil {
		configs = []configMeta{}
	}
	jsonOK(w, configs)
}

// POST /api/v1/user/configs
// Uploads an encrypted config. Body: {name, encrypted_content (base64)}.
func (s *Server) handleUploadUserConfig(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	// 409, not 403: apps treat 401/403 as an expired sign-in.
	if !s.personalImportAllowed() {
		jsonError(w, http.StatusConflict, "Your administrator has turned off importing your own profiles.")
		return
	}

	var req struct {
		Name             string `json:"name"`
		EncryptedContent string `json:"encrypted_content"` // base64
	}
	if err := decode(r, &req); err != nil || req.Name == "" || req.EncryptedContent == "" {
		jsonError(w, http.StatusBadRequest, "name and encrypted_content required")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > maxConfigNameBytes {
		jsonError(w, http.StatusBadRequest, "name must be 1-128 characters")
		return
	}

	blob, err := base64.StdEncoding.DecodeString(req.EncryptedContent)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "encrypted_content must be base64")
		return
	}
	if len(blob) == 0 || len(blob) > maxStoredConfigBytes {
		jsonError(w, http.StatusBadRequest, "encrypted_content is too large")
		return
	}

	// Checked and written in one transaction, holding the user's row, so parallel
	// uploads can't each see room for themselves.
	tx, err := s.db.Beginx()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer tx.Rollback()
	var locked string
	if err := tx.Get(&locked, "SELECT id FROM users WHERE id=? FOR UPDATE", claims.UserID); err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var used struct {
		Count int   `db:"n"`
		Bytes int64 `db:"bytes"`
	}
	if err := tx.Get(&used, "SELECT COUNT(*) AS n, COALESCE(SUM(LENGTH(encrypted_content)), 0) AS bytes FROM user_configs WHERE user_id=?", claims.UserID); err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if used.Count >= maxUserConfigs || used.Bytes+int64(len(blob)) > maxUserConfigsBytes {
		jsonError(w, http.StatusConflict, "You have reached the limit for stored profiles. Delete one you no longer need.")
		return
	}
	id := newUUID()
	if _, err := tx.Exec(
		"INSERT INTO user_configs (id, user_id, name, encrypted_content) VALUES (?, ?, ?, ?)",
		id, claims.UserID, req.Name, blob,
	); err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := tx.Commit(); err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}

	jsonOK(w, map[string]string{"id": id})
}

// GET /api/v1/user/configs/{id}
// Downloads the encrypted content for a config.
func (s *Server) handleDownloadUserConfig(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	id := chi.URLParam(r, "id")

	var row struct {
		Name             string `db:"name"`
		EncryptedContent []byte `db:"encrypted_content"`
	}
	err := s.db.QueryRowx(
		"SELECT name, encrypted_content FROM user_configs WHERE id=? AND user_id=?",
		id, claims.UserID,
	).StructScan(&row)
	if errors.Is(err, sql.ErrNoRows) {
		jsonError(w, http.StatusNotFound, "config not found")
		return
	}
	if err != nil { // not "gone": the apps would take it as deleted
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}

	jsonOK(w, map[string]string{
		"id":                id,
		"name":              row.Name,
		"encrypted_content": base64.StdEncoding.EncodeToString(row.EncryptedContent),
	})
}

// GET /api/v1/admin/user-configs
// Returns all stored configs across all users (metadata only, no content).
func (s *Server) handleAdminListUserConfigs(w http.ResponseWriter, r *http.Request) {
	type row struct {
		ID        string `db:"id"         json:"id"`
		Name      string `db:"name"       json:"name"`
		CreatedAt string `db:"created_at" json:"created_at"`
		UserID    string `db:"user_id"    json:"user_id"`
		Username  string `db:"username"   json:"username"`
		Email     string `db:"email"      json:"email"`
	}
	rows, err := s.db.Queryx(`
		SELECT uc.id, uc.name, uc.created_at, u.id AS user_id, u.username, u.email
		FROM user_configs uc
		JOIN users u ON u.id = uc.user_id
		ORDER BY u.username, uc.created_at DESC
		LIMIT 1000`,
	)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()

	var configs []row
	for rows.Next() {
		var r row
		if err := rows.StructScan(&r); err != nil {
			continue
		}
		configs = append(configs, r)
	}
	if configs == nil {
		configs = []row{}
	}
	jsonOK(w, configs)
}

// DELETE /api/v1/admin/user-configs/{id}
// Deletes a stored config, for good, of anyone whose account the admin may change.
func (s *Server) handleAdminDeleteUserConfig(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var owner string
	if err := s.db.Get(&owner, "SELECT user_id FROM user_configs WHERE id=?", id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			jsonError(w, http.StatusNotFound, "config not found")
			return
		}
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !admin.CanManageItemsOf(s.db, r, owner) {
		jsonError(w, http.StatusForbidden, "not allowed to manage this account")
		return
	}
	res, err := s.db.Exec("DELETE FROM user_configs WHERE id=?", id)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		jsonError(w, http.StatusNotFound, "config not found")
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// DELETE /api/v1/user/configs/{id}
func (s *Server) handleDeleteUserConfig(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	id := chi.URLParam(r, "id")

	res, err := s.db.Exec(
		"DELETE FROM user_configs WHERE id=? AND user_id=?",
		id, claims.UserID,
	)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		jsonError(w, http.StatusNotFound, "config not found")
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}
