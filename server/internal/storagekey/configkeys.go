package storagekey

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"

	"github.com/jmoiron/sqlx"
)

// oldConfigKey is where versions without the storage key keep the key of a
// person's stored profiles. When they find none that they can use, they make
// another one and overwrite what is there. So the encrypted key is in a table they
// don't know, and this column is empty while the database is encrypted. (A new
// column in users would keep them from working: they read all columns of it.)
//
// An older version that runs without "decrypt" then finds no key, makes a second
// one here, and the apps store profiles with it. Nothing of that is lost:
//
//   - Until an admin runs "encrypt", the server goes on with the first key and
//     refuses the second one, like every readable value.
//   - "encrypt" encrypts what the second key opens again with the first one. So one
//     key opens all of a person's profiles, and the second isn't needed any more.
//   - A person who had no key before keeps the one that the older version made.
var oldConfigKey = Column{purpose: "personal-profiles", table: "users", name: "config_key", id: "id", keep: keepUpdated}

// takeConfigKey encrypts the key of one person's stored profiles from where older
// versions keep it, and leaves nothing there.
func (k *Key) takeConfigKey(ctx context.Context, tx *sqlx.Tx, user, old string) (bool, error) {
	first, err := k.firstConfigKey(ctx, tx, user)
	if err != nil {
		return false, err
	}
	if first == "" {
		stored, err := k.sealWhole(ConfigKey, user, old)
		if err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO user_config_keys (user_id, encrypted_key) VALUES (?, ?) ON DUPLICATE KEY UPDATE encrypted_key=VALUES(encrypted_key)", user, stored); err != nil {
			return false, fmt.Errorf("write %s: %w", ConfigKey.of(user), err)
		}
	} else if err := changeProfileKey(ctx, tx, user, old, first); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE users SET config_key=NULL"+keepUpdated+" WHERE id=?", user); err != nil {
		return false, fmt.Errorf("write %s: %w", oldConfigKey.of(user), err)
	}
	return true, nil
}

// firstConfigKey is the key that a person already has, "" for none. One that can't
// be used counts as none: no profile can be opened with it either.
func (k *Key) firstConfigKey(ctx context.Context, tx *sqlx.Tx, user string) (string, error) {
	var stored string
	err := tx.GetContext(ctx, &stored, "SELECT encrypted_key FROM user_config_keys WHERE user_id=?", user)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read %s: %w", ConfigKey.of(user), err)
	}
	plain, err := k.Open(ConfigKey, user, stored)
	if errors.Is(err, ErrDamaged) || err == nil && len(plain) != keySize {
		log.Printf("storage key: %s can't be used. The key that an older version made takes its place", ConfigKey.of(user))
		return "", nil
	}
	return string(plain), err
}

// returnConfigKey puts a readable key back where older versions look for it. One
// that such a version made there meanwhile isn't lost, see changeProfileKey.
func returnConfigKey(ctx context.Context, tx *sqlx.Tx, user, first string) error {
	var second []byte
	if err := tx.GetContext(ctx, &second, "SELECT config_key FROM users WHERE id=?", user); err != nil {
		return fmt.Errorf("read %s: %w", oldConfigKey.of(user), err)
	}
	if len(first) != keySize && len(second) > 0 {
		first = string(second) // see firstConfigKey
	}
	if len(second) > 0 {
		if err := changeProfileKey(ctx, tx, user, string(second), first); err != nil {
			return err
		}
	}
	if err := oldConfigKey.store(ctx, tx, user, first); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM user_config_keys WHERE user_id=?", user); err != nil {
		return fmt.Errorf("write %s: %w", ConfigKey.of(user), err)
	}
	return nil
}

// profile is one that a person stored, encrypted by an app.
type profile struct {
	ID      string `db:"id"`
	Content []byte `db:"encrypted_content"`
}

// storedProfiles are a person's profiles, and the devices to which the old Android
// app may have bound some of them. These are all devices: a phone belongs to whoever
// signed in on it last, and the profiles of the others on it stay bound to it.
func storedProfiles(ctx context.Context, tx *sqlx.Tx, user string) (profiles []profile, devices []string, err error) {
	if err := tx.SelectContext(ctx, &profiles, "SELECT id, encrypted_content FROM user_configs WHERE user_id=? FOR UPDATE", user); err != nil {
		return nil, nil, fmt.Errorf("read user_configs: %w", err)
	}
	if err := tx.SelectContext(ctx, &devices, "SELECT id FROM installations"); err != nil {
		return nil, nil, fmt.Errorf("read installations: %w", err)
	}
	return profiles, devices, nil
}

// changeProfileKey encrypts the profiles that one key opens with another one. What
// that one opens already, or neither does, stays as it is.
func changeProfileKey(ctx context.Context, tx *sqlx.Tx, user, from, to string) error {
	if from == to {
		return nil
	}
	profiles, devices, err := storedProfiles(ctx, tx, user)
	if err != nil {
		return err
	}
	changed, unknown := 0, 0
	for _, p := range profiles {
		if _, _, ok := openProfile(to, p.Content, devices); ok {
			continue
		}
		text, device, ok := openProfile(from, p.Content, devices)
		if !ok {
			unknown++
			continue
		}
		content, err := sealProfile(to, text, device)
		if err != nil {
			return err
		}
		if again, _, ok := openProfile(to, content, devices); !ok || string(again) != string(text) {
			return fmt.Errorf("stored profile %s couldn't be encrypted correctly", p.ID)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE user_configs SET encrypted_content=? WHERE id=?", content, p.ID); err != nil {
			return fmt.Errorf("write user_configs: %w", err)
		}
		changed++
	}
	log.Printf("storage key: user %s had a second key for stored profiles, made by an older version. %d of %d profiles were stored with it and have the first key now", user, changed, len(profiles))
	if unknown > 0 {
		log.Printf("WARNING: %d stored profiles of user %s open with neither key. They stay as they are", unknown, user)
	}
	return nil
}

// The apps encrypt a profile with AES-256-GCM: nonce, encrypted text, tag. Android
// up to 0.7.33 wrote that as base64 into JSON, and bound it to the device's ID. See
// docs/user-profiles-api.md.
type androidProfile struct {
	CT string `json:"ct"`
}

// openProfile also returns the device that a profile is bound to, "" for none.
func openProfile(key string, content []byte, devices []string) (text []byte, device string, ok bool) {
	aead, err := profileCipher(key)
	if err != nil {
		return nil, "", false
	}
	var old androidProfile
	if json.Unmarshal(content, &old) != nil || old.CT == "" {
		text, err = openWith(aead, content, nil)
		return text, "", err == nil
	}
	raw, err := base64.StdEncoding.DecodeString(old.CT)
	if err != nil {
		return nil, "", false
	}
	for _, device := range devices {
		if text, err := openWith(aead, raw, []byte(device)); err == nil {
			return text, device, true
		}
	}
	return nil, "", false
}

func sealProfile(key string, text []byte, device string) ([]byte, error) {
	aead, err := profileCipher(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	if device == "" {
		return aead.Seal(nonce, nonce, text, nil), nil
	}
	return json.Marshal(androidProfile{CT: base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, text, []byte(device)))})
}

func openWith(aead cipher.AEAD, raw, bound []byte) ([]byte, error) {
	if len(raw) < aead.NonceSize() {
		return nil, ErrDamaged
	}
	return aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], bound)
}

func profileCipher(key string) (cipher.AEAD, error) {
	if len(key) != keySize {
		return nil, errors.New("the key of the stored profiles is damaged")
	}
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// forgetConfigKeys deletes what only the lost storage key could open: the encrypted
// keys, and the profiles stored with them. A key that an older version made
// meanwhile is readable, so it stays with the profiles it opens.
func forgetConfigKeys(ctx context.Context, tx *sqlx.Tx) error {
	var people []struct {
		ID  string `db:"id"`
		Key []byte `db:"config_key"`
	}
	if err := tx.SelectContext(ctx, &people, "SELECT u.id, u.config_key FROM users u JOIN user_config_keys k ON k.user_id=u.id FOR UPDATE"); err != nil {
		return err
	}
	for _, person := range people {
		profiles, devices, err := storedProfiles(ctx, tx, person.ID)
		if err != nil {
			return err
		}
		for _, p := range profiles {
			if _, _, ok := openProfile(string(person.Key), p.Content, devices); ok {
				continue
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM user_configs WHERE id=?", p.ID); err != nil {
				return err
			}
		}
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM user_config_keys")
	return err
}
