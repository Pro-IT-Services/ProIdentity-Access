//go:build dbtest

package retention

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/db"
)

func openDB(t *testing.T) *sqlx.DB {
	t.Helper()
	dsn := os.Getenv("PROIDENTITY_TEST_DSN")
	if dsn == "" {
		t.Skip("PROIDENTITY_TEST_DSN not set")
	}
	d, err := db.OpenForMigration(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.MigrateDir(d, os.Getenv("PROIDENTITY_TEST_MIGRATIONS")); err != nil {
		t.Fatal(err)
	}
	return d
}

func count(t *testing.T, d *sqlx.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := d.Get(&n, q, args...); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRetentionRemovesOnlyWhatIsDue(t *testing.T) {
	d := openDB(t)
	now := time.Now()
	old := now.AddDate(0, 0, -200)
	recent := now.AddDate(0, 0, -5)

	device := func(id string, user any, when time.Time) {
		d.MustExec(`INSERT INTO installations (id, device_name, client_public_key, server_private_key, server_public_key, user_id, last_seen, created_at)
			VALUES (?, 'd', 'c', 's', 'p', ?, ?, ?)`, id, user, when, when)
	}
	staleDevice, freshDevice, claimedDevice := uuid.New().String(), uuid.New().String(), uuid.New().String()
	device(staleDevice, nil, old)
	device(freshDevice, nil, recent)
	device(claimedDevice, uuid.New().String(), old) // signed in once: not "unclaimed"

	auditRow := func(when time.Time) string {
		id := uuid.New().String()
		d.MustExec(`INSERT INTO audit_logs (id, ts, method, path, status_code, success) VALUES (?, ?, 'GET', '/x', 200, 1)`, id, when)
		return id
	}
	oldAudit := auditRow(old)

	gone, live := uuid.New().String(), uuid.New().String()
	d.MustExec("INSERT INTO revoked_tokens (token_hash, expires_at) VALUES (?, ?)", gone, now.UTC().Add(-time.Hour))
	d.MustExec("INSERT INTO revoked_tokens (token_hash, expires_at) VALUES (?, ?)", live, now.UTC().Add(time.Hour))

	settings := map[string]string{}
	setting := func(k string) string { return settings[k] }
	Run(context.Background(), d, setting, now)

	if count(t, d, "SELECT COUNT(*) FROM installations WHERE id=?", staleDevice) != 0 {
		t.Error("old device that never signed in was kept")
	}
	if count(t, d, "SELECT COUNT(*) FROM installations WHERE id=?", freshDevice) != 1 {
		t.Error("recent unclaimed device was removed")
	}
	if count(t, d, "SELECT COUNT(*) FROM installations WHERE id=?", claimedDevice) != 1 {
		t.Error("device that has signed in was removed")
	}
	if count(t, d, "SELECT COUNT(*) FROM audit_logs WHERE id=?", oldAudit) != 1 {
		t.Error("audit log must be kept unless an admin sets a limit")
	}
	if count(t, d, "SELECT COUNT(*) FROM revoked_tokens WHERE token_hash=?", gone) != 0 {
		t.Error("expired revocation was kept")
	}
	if count(t, d, "SELECT COUNT(*) FROM revoked_tokens WHERE token_hash=?", live) != 1 {
		t.Error("a revocation still needed was removed: that token would work again")
	}

	settings["retention_audit_days"] = "100"
	Run(context.Background(), d, setting, now)
	if count(t, d, "SELECT COUNT(*) FROM audit_logs WHERE id=?", oldAudit) != 0 {
		t.Error("audit log past the configured limit was kept")
	}

	// 0 means keep, for the tables with a default limit too.
	another := uuid.New().String()
	device(another, nil, old)
	settings["retention_unclaimed_device_days"] = "0"
	Run(context.Background(), d, setting, now)
	if count(t, d, "SELECT COUNT(*) FROM installations WHERE id=?", another) != 1 {
		t.Error("0 must keep rows forever")
	}
}
