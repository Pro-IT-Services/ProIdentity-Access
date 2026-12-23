//go:build dbtest

package session

import (
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"
	"proidentity/internal/db"
)

// C19: a bundle detached from a server stops granting access there, even
// while per-user assignments for it remain.
func TestC19UserResourcesRequireServerBundleAccess(t *testing.T) {
	dsn := os.Getenv("PROIDENTITY_TEST_DSN")
	if dsn == "" {
		t.Skip("PROIDENTITY_TEST_DSN not set")
	}
	d, err := db.OpenForMigration(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.MigrateDir(d, os.Getenv("PROIDENTITY_TEST_MIGRATIONS")); err != nil {
		t.Fatal(err)
	}
	m := NewManager(d, nil, nil, func(string) string { return "" })

	user, srv, bundle, res := uuid.New().String(), uuid.New().String(), uuid.New().String(), uuid.New().String()
	d.MustExec("INSERT INTO resources (id, name, ip_address, type) VALUES (?, 'db', '10.20.0.5', 'host')", res)
	d.MustExec("INSERT INTO resource_groups (id, name) VALUES (?, ?)", bundle, "b-"+bundle[:8])
	d.MustExec("INSERT INTO resource_group_members (resource_group_id, resource_id) VALUES (?, ?)", bundle, res)
	d.MustExec("INSERT INTO user_bundle_access (user_id, server_id, bundle_id) VALUES (?, ?, ?)", user, srv, bundle)

	rules, err := m.userResources(srv, user)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 0 {
		t.Fatalf("bundle not allowed on the server still grants %v", rules)
	}
	d.MustExec("INSERT INTO server_bundle_access (server_id, bundle_id) VALUES (?, ?)", srv, bundle)
	rules, _ = m.userResources(srv, user)
	if len(rules) != 1 || rules[0].CIDR != "10.20.0.5/32" {
		t.Fatalf("rules = %v, want the bundle's resource", rules)
	}
}

// N15: one account can't take the whole address pool.
func TestN15SessionLimit(t *testing.T) {
	dsn := os.Getenv("PROIDENTITY_TEST_DSN")
	if dsn == "" {
		t.Skip("PROIDENTITY_TEST_DSN not set")
	}
	d, err := db.OpenForMigration(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.MigrateDir(d, os.Getenv("PROIDENTITY_TEST_MIGRATIONS")); err != nil {
		t.Fatal(err)
	}
	m := NewManager(d, nil, nil, func(string) string { return "" })
	user := uuid.New().String()
	d.MustExec("INSERT INTO users (id, username, email, password_hash, is_active) VALUES (?, ?, ?, 'x', 1)", user, "u"+user[:8], user[:8]+"@example.test")
	for i := 0; i < maxSessionsPerUser; i++ {
		if err := m.checkSessionLimit(user); err != nil {
			t.Fatalf("session %d refused: %v", i, err)
		}
		d.MustExec("INSERT INTO sessions (id, user_id, client_public_key, assigned_ip) VALUES (?, ?, 'k', ?)", uuid.New().String(), user, "10.0.0.1")
	}
	if err := m.checkSessionLimit(user); !errors.Is(err, ErrTooManySessions) {
		t.Fatalf("over the limit: %v", err)
	}
}
