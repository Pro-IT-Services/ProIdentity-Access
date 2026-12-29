//go:build linux

package remote

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"proidentity/internal/db"
	"proidentity/internal/storagekey"
	"proidentity/remote/papers"
)

// Everything in today's tables that takes the rights away, one after the other.
func TestPersonInTheDatabase(t *testing.T) {
	dsn := os.Getenv("PROIDENTITY_TEST_DSN")
	if dsn == "" {
		t.Skip("PROIDENTITY_TEST_DSN not set")
	}
	m, err := db.OpenForMigration(dsn)
	check(t, err)
	defer m.Close()
	check(t, db.MigrateDir(m, os.Getenv("PROIDENTITY_TEST_MIGRATIONS")))
	d, err := db.Open(dsn)
	check(t, err)
	defer d.Close()

	in := signIn{Person: "u1", Installation: "i1", TokenVersion: 3, Session: "hash", Until: time.Now().Add(time.Hour).Unix()}
	fill := func() {
		for _, table := range []string{"revoked_tokens", "installations", "user_groups", "`groups`", "users"} {
			d.MustExec("DELETE FROM " + table)
		}
		d.MustExec("INSERT INTO users (id, username, first_name, last_name, email, password_hash, is_admin, is_active, token_version) VALUES ('u1', 'anna', 'Anna', 'Example', 'a@example.test', 'x', 1, 1, 3), ('u2', 'bernd', '', '', 'b@example.test', 'x', 0, 1, 3)")
		d.MustExec("INSERT INTO `groups` (id, name) VALUES ('r1', 'Technicians'), ('r2', 'Office')")
		d.MustExec("INSERT INTO user_groups (user_id, group_id) VALUES ('u1', 'r1'), ('u2', 'r1')")
		d.MustExec("INSERT INTO installations (id, device_name, client_public_key, server_private_key, server_public_key, user_id) VALUES ('i1', 'PC-ANNA', 'x', 'x', 'x', 'u1')")
	}
	fill()
	want := person{Username: "anna", Name: "Anna Example", Email: "a@example.test", Computer: "PC-ANNA", Admin: true, Roles: []string{"r1"}}
	if p, err := (tables{db: d}).person(in); err != nil || !reflect.DeepEqual(p, want) {
		t.Fatal(p, err)
	}
	if p, err := (tables{db: d}).account("u2"); err != nil || p.Username != "bernd" || p.Name != "" || p.Admin {
		t.Error(p, err)
	}
	all, err := (tables{db: d}).everybody()
	if err != nil || len(all.People) != 2 || all.People[0] != (papers.Account{ID: "u1", Username: "anna", Name: "Anna Example"}) || len(all.Roles) != 2 || len(all.Roles[1].People) != 2 || len(all.Roles[0].People) != 0 {
		t.Error(all, err)
	}
	for what, change := range map[string]string{
		"blocked":                 "UPDATE users SET is_active=0 WHERE id='u1'",
		"deleted":                 "DELETE FROM users WHERE id='u1'",
		"another password":        "UPDATE users SET token_version=4 WHERE id='u1'",
		"computer revoked":        "UPDATE installations SET is_active=0",
		"computer deleted":        "DELETE FROM installations",
		"computer of another one": "UPDATE installations SET user_id='u2'",
		"signed out":              "INSERT INTO revoked_tokens (token_hash, expires_at) VALUES ('hash', NOW() + INTERVAL 1 DAY)",
	} {
		fill()
		d.MustExec(change)
		if _, err := (tables{db: d}).person(in); !errors.Is(err, errNotAllowed) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, err := (tables{db: d}).account("u3"); !errors.Is(err, errNotAllowed) {
		t.Error("nobody:", err)
	}
	fill()
	old := in
	old.Until = time.Now().Unix()
	if _, err := (tables{db: d}).person(old); !errors.Is(err, errNotAllowed) {
		t.Error("a sign-in that has run out:", err)
	}
	d.MustExec("UPDATE installations SET device_name='two\nlines'")
	if p, err := (tables{db: d}).person(in); err != nil || p.Computer != "Computer i1" {
		t.Error(p, err)
	}

	// The key for ProIdentity: as the panel stores it, and nothing that isn't encrypted.
	storagekey.Settle = 0
	key, err := storagekey.Start(t.Context(), d, filepath.Join(t.TempDir(), "storage.key"))
	check(t, err)
	defer key.Close()
	at := tables{d, key}
	set := func(value string) {
		d.MustExec("REPLACE INTO settings (`key`, `value`) VALUES (?, ?)", storagekey.PushAPIKey, value)
	}
	d.MustExec("DELETE FROM settings WHERE `key`=?", storagekey.PushAPIKey)
	if k, err := at.apiKey(); k != "" || err != nil {
		t.Error("no key:", k, err)
	}
	sealed, err := key.Seal(storagekey.Setting, storagekey.PushAPIKey, []byte("pi_live_test"))
	check(t, err)
	set(sealed)
	if k, err := at.apiKey(); k != "pi_live_test" || err != nil {
		t.Error("the key:", k, err)
	}
	set("pi_live_readable")
	if k, err := at.apiKey(); k != "" || err == nil || strings.Contains(err.Error(), "pi_live") {
		t.Error("a readable key:", k, err)
	}
	d.Close()
	if _, err := (tables{db: d}).person(in); err == nil || errors.Is(err, errNotAllowed) {
		t.Error("without a database nobody knows:", err)
	}
}
