//go:build dbtest

package db

import (
	"context"
	"database/sql/driver"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
)

// The two defaults utf8mb4 has had: up to MariaDB 11.4, and from 11.5 on.
const (
	oldDefault = "utf8mb4_general_ci"
	newDefault = "utf8mb4_uca1400_ai_ci"
)

// emptyDatabase drops all tables of the scratch database.
func emptyDatabase(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("PROIDENTITY_TEST_DSN")
	if dsn == "" {
		t.Skip("PROIDENTITY_TEST_DSN not set")
	}
	d := connect(t, dsn)
	d.SetMaxOpenConns(1)
	var tables []string
	if err := d.Select(&tables, "SHOW TABLES"); err != nil {
		t.Fatal(err)
	}
	d.MustExec("SET FOREIGN_KEY_CHECKS=0")
	for _, tb := range tables {
		d.MustExec("DROP TABLE `" + tb + "`")
	}
	return dsn
}

func connect(t *testing.T, dsn string) *sqlx.DB {
	t.Helper()
	d, err := OpenForMigration(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// engineDefault makes the server behave like one whose default is collation,
// and returns a new connection to it.
func engineDefault(t *testing.T, dsn, collation string) *sqlx.DB {
	t.Helper()
	d := connect(t, dsn)
	var before struct {
		Name  string `db:"Variable_name"`
		Value string `db:"Value"`
	}
	if err := d.Get(&before, "SHOW GLOBAL VARIABLES LIKE 'character_set_collations'"); err != nil {
		t.Skipf("this MariaDB can't change the default collation: %v", err)
	}
	d.MustExec("SET GLOBAL character_set_collations='utf8mb4=" + collation + "'")
	t.Cleanup(func() {
		if r, err := sqlx.Connect("mysql", dsn); err == nil {
			r.Exec("SET GLOBAL character_set_collations=?", before.Value)
			r.Close()
		}
	})
	return connect(t, dsn)
}

// applyBefore runs the migrations sorted before stop, as they are in the files.
func applyBefore(t *testing.T, d *sqlx.DB, stop string) {
	t.Helper()
	dir := t.TempDir()
	files, _ := filepath.Glob(filepath.Join(os.Getenv("PROIDENTITY_TEST_MIGRATIONS"), "*.sql"))
	for _, f := range files {
		if filepath.Base(f) < stop {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(f)), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := MigrateDir(d, dir); err != nil {
		t.Fatal(err)
	}
}

// applyOldWay runs one migration as versions up to 0.7.36 did: with whatever
// default the server has.
func applyOldWay(t *testing.T, d *sqlx.DB, name string) error {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(os.Getenv("PROIDENTITY_TEST_MIGRATIONS"), name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(string(b)); err != nil {
		return err
	}
	d.MustExec("INSERT INTO schema_migrations (filename) VALUES (?)", name)
	return nil
}

func idCollation(t *testing.T, d *sqlx.DB, table, column string) string {
	t.Helper()
	var c string
	if err := d.Get(&c, `SELECT COLLATION_NAME FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?`, table, column); err != nil {
		t.Fatalf("%s.%s: %v", table, column, err)
	}
	return c
}

func defaultCollation(t *testing.T, d *sqlx.DB) string {
	t.Helper()
	var c string
	if err := d.Get(&c, newTableCollation); err != nil {
		t.Fatal(err)
	}
	return c
}

// checkMigrated applies everything that is left, twice (a second start), and
// checks that the tables that refer to users fit together with it.
func checkMigrated(t *testing.T, d *sqlx.DB, want string) {
	t.Helper()
	dir := os.Getenv("PROIDENTITY_TEST_MIGRATIONS")
	for start := 1; start <= 2; start++ {
		if err := MigrateDir(d, dir); err != nil {
			t.Fatalf("start %d: %v", start, err)
		}
	}
	for _, c := range [][2]string{
		{"users", "id"}, {"notification_recipients", "user_id"}, {"notification_outbox", "id"}, {"user_signin_ips", "user_id"},
		{"dashboards", "id"}, {"dashboard_users", "user_id"}, {"dashboard_items", "id"}, {"server_local_network", "server_id"},
		{"users", "totp_secret"}, {"users", "totp_pending_secret"},
	} {
		if got := idCollation(t, d, c[0], c[1]); got != want {
			t.Errorf("%s.%s is %s, want %s", c[0], c[1], got, want)
		}
	}
	var n int
	if err := d.Get(&n, "SELECT COUNT(*) FROM users u JOIN notification_recipients r ON r.user_id = u.id"); err != nil {
		t.Errorf("who is alerted can't be read: %v", err)
	}
}

func TestNewInstallMigratesWithEitherDefault(t *testing.T) {
	for _, def := range []string{oldDefault, newDefault} {
		t.Run(def, func(t *testing.T) {
			d := engineDefault(t, emptyDatabase(t), def)
			var version string
			d.Get(&version, "SELECT VERSION()")
			t.Logf("MariaDB %s", version)
			checkMigrated(t, d, def)
		})
	}
}

// Without any change of the default: what a server upgraded in place sees.
func TestNewInstallMigratesWithTheServersOwnDefault(t *testing.T) {
	d := connect(t, emptyDatabase(t))
	if err := MigrateDir(d, os.Getenv("PROIDENTITY_TEST_MIGRATIONS")); err != nil {
		t.Fatal(err)
	}
	checkMigrated(t, d, idCollation(t, d, "users", "id"))
}

// Where new tables already get the collation of users.id, the start must not
// depend on a variable that only some MariaDB versions have.
func TestTheDefaultIsLeftAloneWhereItFits(t *testing.T) {
	dsn := emptyDatabase(t)
	d := connect(t, dsn)
	d.SetMaxOpenConns(1) // MigrateDir gives its connection back to look at
	var before, after string
	if err := d.Get(&before, "SELECT @@SESSION.character_set_collations"); err != nil {
		t.Skipf("this MariaDB can't change the default collation: %v", err)
	}
	checkMigrated(t, d, defaultCollation(t, d))
	if err := d.Get(&after, "SELECT @@SESSION.character_set_collations"); err != nil || after != before {
		t.Errorf("character_set_collations is %q %v, want it unchanged: %q", after, err, before)
	}
}

// What the start compares users.id with must be what a new table really gets,
// also when the DSN gives the connection a collation of its own.
func TestTheDefaultIsReadCorrectly(t *testing.T) {
	for _, def := range []string{oldDefault, newDefault} {
		t.Run(def, func(t *testing.T) {
			d := engineDefault(t, emptyDatabase(t), def)
			d.SetMaxOpenConns(1)
			d.MustExec("SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci")
			d.MustExec("CREATE TABLE probe (id CHAR(36) PRIMARY KEY) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4")
			read, real := defaultCollation(t, d), idCollation(t, d, "probe", "id")
			if read != def || real != def {
				t.Errorf("read %s, a table gets %s, want %s", read, real, def)
			}
		})
	}
}

// A13: the database is older than the default the engine has now. 022 was
// applied after the engine's upgrade, 024 and 025 weren't yet.
func TestMigrationsFollowTheCollationOfUsersAfterAnEngineUpgrade(t *testing.T) {
	for _, c := range []struct{ before, now string }{{oldDefault, newDefault}, {newDefault, oldDefault}} {
		t.Run(c.before, func(t *testing.T) {
			dsn := emptyDatabase(t)
			applyBefore(t, engineDefault(t, dsn, c.before), "022")
			d := engineDefault(t, dsn, c.now)
			for _, name := range []string{"022_notifications.sql", "023_account_setup.sql"} {
				if err := applyOldWay(t, d, name); err != nil {
					t.Fatal(err)
				}
			}
			d.MustExec(`INSERT INTO users (id, username, email, password_hash) VALUES ('u1', 'one', 'one@example.test', 'x')`)
			d.MustExec(`INSERT INTO notification_recipients (user_id, created_at) VALUES ('u1', NOW())`)
			var n int
			if err := d.Get(&n, "SELECT COUNT(*) FROM users u JOIN notification_recipients r ON r.user_id = u.id"); err == nil {
				t.Fatal("the test doesn't reproduce the mixed collations")
			}

			checkMigrated(t, d, c.before)
			if err := d.Get(&n, "SELECT COUNT(*) FROM users u JOIN notification_recipients r ON r.user_id = u.id"); err != nil || n != 1 {
				t.Errorf("recipients after the repair = %d %v, want the one that was there", n, err)
			}
		})
	}
}

// Such a server already tried 0.7.30 or later and stopped in the middle of 024.
func TestAStartThatFailedIn024CanBeRepeated(t *testing.T) {
	dsn := emptyDatabase(t)
	applyBefore(t, engineDefault(t, dsn, oldDefault), "024")
	d := engineDefault(t, dsn, newDefault)
	if err := applyOldWay(t, d, "024_dashboards.sql"); err == nil {
		t.Fatal("the test doesn't reproduce the failed start")
	}
	if got := idCollation(t, d, "dashboards", "id"); got != newDefault {
		t.Fatalf("table left behind is %s", got)
	}
	checkMigrated(t, d, oldDefault)
}

// oneMigration is a folder with a migration that shows how often it ran.
func oneMigration(t *testing.T, script string) (dir string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "001_once.sql"), []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

const countRuns = "CREATE TABLE IF NOT EXISTS ran (n INT); DO SLEEP(1); INSERT INTO ran VALUES (1);"

func ran(t *testing.T, d *sqlx.DB) (n int) {
	t.Helper()
	if err := d.Get(&n, "SELECT COUNT(*) FROM ran"); err != nil {
		t.Fatal(err)
	}
	return n
}

// A start that can't read which migrations are applied must not apply one again:
// what is there meanwhile could be changed or gone after it.
func TestAMigrationIsntAppliedOnAGuess(t *testing.T) {
	d := connect(t, emptyDatabase(t))
	dir := oneMigration(t, countRuns)
	if err := MigrateDir(d, dir); err != nil {
		t.Fatal(err)
	}
	// Every read of the table fails, and nothing else.
	d.MustExec("RENAME TABLE schema_migrations TO applied")
	d.MustExec("CREATE VIEW schema_migrations AS SELECT * FROM applied WHERE filename=(SELECT '1' UNION SELECT '2')")
	err := MigrateDir(d, dir)
	d.MustExec("DROP VIEW schema_migrations")
	if err == nil || !strings.Contains(err.Error(), "read schema_migrations") {
		t.Errorf("start: %v", err)
	}
	if n := ran(t, d); n != 1 {
		t.Errorf("the migration ran %d times", n)
	}
}

// A start whose migration isn't noted must not go on: the next one applies it
// again, and by then the database would be in use.
func TestAMigrationThatIsntNotedStopsTheStart(t *testing.T) {
	d := connect(t, emptyDatabase(t))
	if err := MigrateDir(d, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	d.MustExec("CREATE TRIGGER fail_here BEFORE INSERT ON schema_migrations FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='no room'")
	dir := oneMigration(t, countRuns)
	if err := MigrateDir(d, dir); err == nil || !strings.Contains(err.Error(), "001_once.sql") || !strings.Contains(err.Error(), "no room") {
		t.Errorf("start: %v", err)
	}
	d.MustExec("DROP TRIGGER fail_here")
	for range 2 {
		if err := MigrateDir(d, dir); err != nil {
			t.Fatal(err)
		}
	}
	if n := ran(t, d); n != 2 {
		t.Errorf("the migration ran %d times, want once more and then never again", n)
	}
}

func waitAtMost(t *testing.T, limit time.Duration) {
	old := lockWait
	lockWait = limit
	t.Cleanup(func() { lockWait = old })
}

// Two servers that start at once: the second one waits, and finds it done.
func TestServersMigrateOneAfterTheOther(t *testing.T) {
	dsn := emptyDatabase(t)
	dir := oneMigration(t, countRuns)
	waitAtMost(t, 20*time.Second) // less than idleLimit: the lock has to be given back
	errs := make([]error, 3)
	var wg sync.WaitGroup
	for i := range errs {
		d := connect(t, dsn)
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = MigrateDir(d, dir)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("server %d: %v", i, err)
		}
	}
	if n := ran(t, connect(t, dsn)); n != 1 {
		t.Errorf("the migration ran %d times", n)
	}
}

// A start waits for another server that is migrating, but not forever, and not for
// one that is gone.
func TestAStartWaitsForTheMigrationsOfAnotherServer(t *testing.T) {
	dsn := emptyDatabase(t)
	dir := oneMigration(t, countRuns)
	other, d := connect(t, dsn), connect(t, dsn)
	ctx := context.Background()
	lock := func() *sqlx.Conn {
		t.Helper()
		conn, err := other.Connx(ctx)
		if err == nil {
			err = lockMigrations(ctx, conn)
		}
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}

	working := lock()
	waitAtMost(t, time.Second)
	if err := MigrateDir(d, dir); err == nil || !strings.Contains(err.Error(), "another server is still migrating") {
		t.Errorf("start while another server migrates: %v", err)
	}
	var tables []string
	if err := d.Select(&tables, "SHOW TABLES"); err != nil || len(tables) > 0 {
		t.Errorf("it changed the database meanwhile: %v %v", tables, err)
	}

	// The other server crashes: its connection ends without a word about the lock.
	waitAtMost(t, 20*time.Second)
	_ = working.Raw(func(any) error { return driver.ErrBadConn })
	if err := MigrateDir(d, dir); err != nil {
		t.Errorf("start after a crash: %v", err)
	}

	// Its machine loses its power: the connection stays, and nothing comes from it.
	old := idleLimit
	idleLimit = 2
	defer func() { idleLimit = old }()
	defer lock().Close()
	if err := MigrateDir(d, dir); err != nil {
		t.Errorf("start after a power failure: %v", err)
	}
}
