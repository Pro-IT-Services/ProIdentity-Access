//go:build dbtest

package storagekey

// These need a scratch database, which is wiped:
//
//	PROIDENTITY_TEST_DSN='root:pw@tcp(127.0.0.1:3306)/proidentity_test' \
//	PROIDENTITY_TEST_MIGRATIONS=./migrations go test -tags dbtest ./internal/storagekey/

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	"proidentity/internal/db"
)

var ctx = context.Background()

func init() { Settle = 0 } // no server in most of these tests loses its connection

// secrets are the readable values the test database starts with: column, row, value.
type secret struct {
	c     Column
	row   string
	value string
}

const perColumn = 5

// oldDatabase is one that a version before the storage key filled, brought up to
// date by the migrations. Every column for secrets has some rows.
func oldDatabase(t *testing.T) (*sqlx.DB, []secret) {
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
	var tables []string
	if err := d.Select(&tables, "SHOW TABLES"); err != nil {
		t.Fatal(err)
	}
	drop := "SET FOREIGN_KEY_CHECKS=0;"
	for _, table := range tables {
		drop += "DROP TABLE `" + table + "`;"
	}
	d.MustExec(drop + "SET FOREIGN_KEY_CHECKS=1")

	all := os.Getenv("PROIDENTITY_TEST_MIGRATIONS")
	before := t.TempDir()
	files, _ := filepath.Glob(filepath.Join(all, "*.sql"))
	for _, f := range files {
		if filepath.Base(f) < "028" {
			text, err := os.ReadFile(f)
			if err == nil {
				err = os.WriteFile(filepath.Join(before, filepath.Base(f)), text, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := db.MigrateDir(d, before); err != nil {
		t.Fatal(err)
	}

	var out []secret
	add := func(c Column, row, value string) { out = append(out, secret{c, row, value}) }
	for i := range perColumn {
		id := func(kind string) string { return fmt.Sprintf("%s-%d", kind, i) }
		raw := bytes.Repeat([]byte{0xf0, byte(i), 0x00, 0xff}, 8) // not text
		d.MustExec("INSERT INTO users (id, username, email, password_hash, totp_enabled, setup_complete, totp_secret, totp_pending_secret, config_key, updated_at) VALUES (?, ?, ?, 'hash', 1, 1, ?, ?, ?, '2026-01-02 03:04:05')",
			id("user"), id("user"), id("user"), id("TOTPSECRET"), id("PENDINGSECRET"), raw)
		add(TOTPSecret, id("user"), id("TOTPSECRET"))
		add(TOTPPendingSecret, id("user"), id("PENDINGSECRET"))
		add(ConfigKey, id("user"), string(raw))
		d.MustExec("INSERT INTO wg_servers (id, name, endpoint, interface_name, private_key, public_key, subnet) VALUES (?, 'main', 'x', 'wg0', ?, 'public', '10.0.0.0/24')", id("server"), id("SERVERKEY"))
		add(ServerKey, id("server"), id("SERVERKEY"))
		d.MustExec("INSERT INTO installations (id, device_name, client_public_key, server_private_key, server_public_key) VALUES (?, 'PC', 'x', ?, 'y')", id("device"), id("DEVICEKEY"))
		add(DeviceKey, id("device"), id("DEVICEKEY"))
		for _, p := range []Column{OpenVPNProfile, WireGuardProfile} {
			value := id(p.table) + strings.Repeat("P", 100_000)
			d.MustExec("INSERT INTO "+p.table+" (id, name, config_encrypted, updated_at) VALUES (?, 'Office', ?, '2026-01-02 03:04:05')", id("profile"), value)
			add(p, id("profile"), value)
		}
	}
	d.MustExec("INSERT INTO wg_servers (id, name, endpoint, interface_name, private_key, public_key, subnet, external) VALUES ('external', 'x', 'x', 'wg9', '', 'public', '10.9.0.0/24', 1)")
	for _, name := range []string{PushAPIKey, PushProtection, ProfileKey} {
		d.MustExec("INSERT INTO settings (`key`, `value`) VALUES (?, ?)", name, "SECRET-"+name)
		add(Setting, name, "SECRET-"+name)
	}
	if err := db.MigrateDir(d, all); err != nil {
		t.Fatal(err)
	}
	return d, out
}

func stored(t *testing.T, d *sqlx.DB, c Column, row string) string {
	t.Helper()
	if c == ConfigKey { // readable it is in another place
		if v := stored(t, d, oldConfigKey, row); v != "" {
			return v
		}
	}
	var v []byte
	if err := d.Get(&v, "SELECT `"+c.name+"` FROM `"+c.table+"` WHERE `"+c.id+"`=?", row); err != nil {
		t.Fatalf("%s: %v", c.of(row), err)
	}
	return string(v)
}

func put(t *testing.T, d *sqlx.DB, c Column, row, value string) {
	t.Helper()
	d.MustExec("UPDATE `"+c.table+"` SET `"+c.name+"`=?"+c.keep+" WHERE `"+c.id+"`=?", []byte(value), row)
}

func mustStart(t *testing.T, d *sqlx.DB, path string) *Key {
	t.Helper()
	k, err := Start(ctx, d, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Close)
	return k
}

func fileState(t *testing.T, path string) state {
	t.Helper()
	f, err := readFile(path)
	if err != nil || f == nil {
		t.Fatalf("key file: %v %v", f, err)
	}
	return f.state
}

// everything is the text of all tables, to compare or to search.
func everything(t *testing.T, d *sqlx.DB) string {
	t.Helper()
	var tables []string
	if err := d.Select(&tables, "SHOW TABLES"); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, table := range tables {
		rows, err := d.Queryx("SELECT * FROM `" + table + "`")
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for rows.Next() {
			values, err := rows.SliceScan()
			if err != nil {
				t.Fatal(err)
			}
			lines = append(lines, fmt.Sprintf("%s %q\n", table, values))
		}
		rows.Close()
		slices.Sort(lines)
		out.WriteString(strings.Join(lines, ""))
	}
	return out.String()
}

// intact checks that no value is lost: each is either readable as it was, or the
// key opens it. It returns how many are encrypted.
func intact(t *testing.T, d *sqlx.DB, path string, all []secret) (encrypted int) {
	t.Helper()
	f, err := readFile(path)
	if err != nil || f == nil {
		t.Fatalf("key file: %v %v", f, err)
	}
	for _, s := range all {
		v := stored(t, d, s.c, s.row)
		if v == s.value {
			continue
		}
		got, err := f.key.Open(s.c, s.row, v)
		if err != nil || string(got) != s.value {
			t.Fatalf("%s is lost: %v", s.c.of(s.row), err)
		}
		encrypted++
	}
	return encrypted
}

func allEncrypted(t *testing.T, d *sqlx.DB, path string, all []secret) {
	t.Helper()
	if n := intact(t, d, path, all); n != len(all) {
		t.Fatalf("%d of %d values are encrypted", n, len(all))
	}
	if s := fileState(t, path); s != stateEncrypted {
		t.Fatalf("the key file says %s", s)
	}
}

func TestTheFirstStartEncryptsEverything(t *testing.T) {
	d, all := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	k := mustStart(t, d, path)
	allEncrypted(t, d, path, all)
	if info, err := os.Stat(path); err != nil || readableByOthers(info) {
		t.Errorf("key file: %v %v", info.Mode(), err)
	}

	// What a thief of the database gets.
	stolen := everything(t, d)
	for _, s := range all {
		if s.c != ConfigKey && strings.Contains(stolen, s.value[:min(len(s.value), 60)]) {
			t.Errorf("%s is still readable in the database", s.c.of(s.row))
		}
	}
	// Nothing else changed: no value where there was none, no time of a change.
	if v := stored(t, d, ServerKey, "external"); v != "" {
		t.Errorf("the external server got a key: %s", v)
	}
	for _, table := range []string{"users", "openvpn_profiles", "wireguard_profiles"} {
		var n int
		if err := d.Get(&n, "SELECT COUNT(*) FROM "+table+" WHERE updated_at='2026-01-02 03:04:05'"); err != nil || n != perColumn {
			t.Errorf("%s: %d rows kept their time, %v", table, n, err)
		}
	}

	// The next start finds everything in place and changes nothing.
	text, _ := os.ReadFile(path)
	again := mustStart(t, d, path)
	if !again.equal(*k) || everything(t, d) != stolen {
		t.Error("the second start changed something")
	}
	if now, _ := os.ReadFile(path); string(now) != string(text) {
		t.Error("the second start wrote the key file")
	}
}

// A copy that someone put back often has the rights of any new file.
func TestTheKeyFileIsForItsOwnerOnly(t *testing.T) {
	d, _ := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	mustStart(t, d, path)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	said := captureLog(t)
	mustStart(t, d, path)
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode after the start: %v %v", info.Mode(), err)
	}
	if !strings.Contains(said(), "only its owner can read it now") {
		t.Error("the log doesn't mention it")
	}
}

// Where the key can't be kept, nothing is encrypted with it.
func TestNoKeyWithoutAPlaceForIt(t *testing.T) {
	d, _ := oldDatabase(t)
	before := everything(t, d)
	missing := filepath.Join(t.TempDir(), "not-mounted", "storage.key")
	if _, err := Start(ctx, d, missing); err == nil || !strings.Contains(err.Error(), "must be a volume") {
		t.Errorf("missing folder: %v", err)
	}
	// Something that can't be replaced is where the file has to be written.
	path := filepath.Join(t.TempDir(), "storage.key")
	if err := os.MkdirAll(filepath.Join(path+".new", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(ctx, d, path); err == nil || !strings.Contains(err.Error(), "needs to write to this folder") {
		t.Errorf("folder that can't be written: %v", err)
	}
	if everything(t, d) != before {
		t.Error("the database was changed")
	}
}

// failAt makes changing one row of a column fail, like a crash there. The function
// it returns takes that away.
func failAt(d *sqlx.DB, c Column, row string) func() {
	if c == ConfigKey { // changed together with the encrypted one
		c = oldConfigKey
	}
	d.MustExec("CREATE TRIGGER fail_here BEFORE UPDATE ON `" + c.table + "` FOR EACH ROW IF NEW.`" + c.id + "`='" + row +
		"' AND NOT (NEW.`" + c.name + "` <=> OLD.`" + c.name + "`) THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='interrupted'; END IF")
	return func() { d.MustExec("DROP TRIGGER fail_here") }
}

// halfway is a row in the middle of a transaction, with others before it done.
func halfway(c Column, all []secret) string {
	var rows []string
	for _, s := range all {
		if s.c == c {
			rows = append(rows, s.row)
		}
	}
	slices.Sort(rows)
	return rows[min(3, len(rows)-1)]
}

func smallBatches(t *testing.T) {
	old := batch
	batch = 2
	t.Cleanup(func() { batch = old })
}

func TestAnInterruptedStartGoesOnWhereItStopped(t *testing.T) {
	smallBatches(t)
	for _, c := range columns {
		t.Run(c.table+"."+c.name, func(t *testing.T) {
			d, all := oldDatabase(t)
			path := filepath.Join(t.TempDir(), "storage.key")
			repair := failAt(d, c, halfway(c, all))
			if _, err := Start(ctx, d, path); err == nil || !strings.Contains(err.Error(), "interrupted") {
				t.Fatalf("the test doesn't interrupt: %v", err)
			}
			if n := intact(t, d, path, all); n == len(all) || (c != TOTPSecret && n == 0) {
				t.Fatalf("%d of %d encrypted, that isn't halfway", n, len(all))
			}
			if s := fileState(t, path); s != stateReadable {
				t.Fatalf("the key file says %s already", s)
			}
			first, _ := readFile(path)
			// It fails again as long as the reason is there, and loses nothing.
			if _, err := Start(ctx, d, path); err == nil {
				t.Fatal("started with values that aren't encrypted")
			}
			repair()
			if k := mustStart(t, d, path); !k.equal(first.key) {
				t.Error("the second start made another key")
			}
			allEncrypted(t, d, path, all)
		})
	}
}

// Interrupted outside of the tables: around the key file and the check.
func TestAnInterruptionAroundTheKeyFile(t *testing.T) {
	d, all := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")

	// While the file was written: only the other name is there.
	if err := os.WriteFile(path+".new", []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The file is there, and the database doesn't know about it yet.
	f := keyFile{key: newKey(), state: stateReadable}
	if err := writeFile(path, f); err != nil {
		t.Fatal(err)
	}
	if k := mustStart(t, d, path); !k.equal(f.key) {
		t.Fatal("another key was made")
	}
	allEncrypted(t, d, path, all)

	// Everything is encrypted, and only the file doesn't say so yet.
	if err := writeFile(path, f); err != nil {
		t.Fatal(err)
	}
	mustStart(t, d, path)
	allEncrypted(t, d, path, all)
}

func TestTwoStartsAtOnceMakeOneKey(t *testing.T) {
	d, all := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	keys := make([]*Key, 4)
	errs := make([]error, len(keys))
	var wg sync.WaitGroup
	for i := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			keys[i], errs[i] = Start(ctx, d, path)
		}()
	}
	wg.Wait()
	for i, k := range keys {
		if errs[i] != nil || !k.equal(*keys[0]) {
			t.Fatalf("start %d: %v, or another key", i, errs[i])
		}
		k.Close()
	}
	allEncrypted(t, d, path, all)
}

// Two servers that share a database, but not the folder of the key.
func TestTwoServersWithOneDatabaseMakeOneKey(t *testing.T) {
	d, all := oldDatabase(t)
	paths := []string{filepath.Join(t.TempDir(), "storage.key"), filepath.Join(t.TempDir(), "storage.key")}
	errs := make([]error, len(paths))
	var wg sync.WaitGroup
	for i, path := range paths {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var k *Key
			k, errs[i] = Start(ctx, d, path)
			k.Close()
		}()
	}
	wg.Wait()
	if errs[0] != nil { // whoever was first
		paths[0], paths[1], errs[0], errs[1] = paths[1], paths[0], errs[1], errs[0]
	}
	if errs[0] != nil || !errors.Is(errs[1], errMissing) {
		t.Fatalf("starts: %v, %v", errs[0], errs[1])
	}
	if _, err := os.Stat(paths[1]); !errors.Is(err, os.ErrNotExist) {
		t.Error("a second key was made")
	}
	allEncrypted(t, d, paths[0], all)
}

func TestAMissingOrWrongKeyStopsTheStart(t *testing.T) {
	d, all := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	mustStart(t, d, path).Close()
	right, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	try := func(name string, want error) {
		t.Helper()
		before := everything(t, d)
		text, _ := os.ReadFile(path)
		for command, run := range map[string]func() error{
			"start":   func() error { k, err := Start(ctx, d, path); k.Close(); return err },
			"encrypt": func() error { return Encrypt(ctx, d, path, io.Discard) },
			"decrypt": func() error { return Decrypt(ctx, d, path, io.Discard) },
			"check":   func() error { return Check(ctx, d, path, io.Discard) },
		} {
			if err := run(); err == nil || want != nil && !errors.Is(err, want) {
				t.Errorf("%s, %s: %v, want %v", name, command, err, want)
			}
		}
		if now, _ := os.ReadFile(path); everything(t, d) != before || string(now) != string(text) {
			t.Errorf("%s: something was changed", name)
		}
	}
	for _, check := range []string{"with the check", "check deleted"} {
		os.Remove(path)
		try("file missing, "+check, errMissing)
		for _, s := range []state{stateReadable, stateEncrypted} {
			if err := writeFile(path, keyFile{key: newKey(), state: s}); err != nil {
				t.Fatal(err)
			}
			try("wrong key, "+string(s)+", "+check, errWrong)
		}
		os.WriteFile(path, right[:len(right)-9], 0o600)
		try("file damaged, "+check, nil)
		d.MustExec("DELETE FROM settings WHERE `key`=?", checkRow)
	}

	// With the right file back, all is well, also without the check.
	os.WriteFile(path, right, 0o600)
	mustStart(t, d, path)
	allEncrypted(t, d, path, all)
	if err := Check(ctx, d, path, io.Discard); err != nil {
		t.Error(err)
	}
}

// Whoever can write to the database can neither move a value nor put one in.
func TestMovedAndReadableValuesAreRefused(t *testing.T) {
	d, all := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	k := mustStart(t, d, path)

	put(t, d, TOTPSecret, "user-1", stored(t, d, TOTPSecret, "user-0"))
	put(t, d, TOTPPendingSecret, "user-2", stored(t, d, TOTPSecret, "user-2"))
	put(t, d, TOTPSecret, "user-3", "ATTACKERSECRET")
	said := captureLog(t)
	k.Close()
	k = mustStart(t, d, path) // a restart takes nothing over
	for row, c := range map[string]Column{"user-1": TOTPSecret, "user-2": TOTPPendingSecret} {
		if _, err := k.Open(c, row, stored(t, d, c, row)); !errors.Is(err, ErrDamaged) {
			t.Errorf("moved to %s: %v", c.of(row), err)
		}
	}
	if v := stored(t, d, TOTPSecret, "user-3"); v != "ATTACKERSECRET" {
		t.Error("the readable value was encrypted by the start")
	} else if _, err := k.Open(TOTPSecret, "user-3", v); !errors.Is(err, ErrReadable) {
		t.Errorf("readable value: %v", err)
	}

	var out strings.Builder
	if err := Check(ctx, d, path, &out); err == nil {
		t.Error("the check found nothing")
	}
	for _, text := range []string{out.String(), said()} {
		for _, place := range []string{TOTPSecret.of("user-1"), TOTPPendingSecret.of("user-2"), TOTPSecret.of("user-3")} {
			if !strings.Contains(text, place) {
				t.Errorf("%s isn't named in %q", place, text)
			}
		}
		if strings.Contains(text, "ATTACKERSECRET") || strings.Contains(text, mark) {
			t.Errorf("a value is shown: %s", text)
		}
	}

	// Going back would hand the foreign value to a version that takes it.
	k.Close()
	if err := Decrypt(ctx, d, path, io.Discard); err == nil || !strings.Contains(err.Error(), TOTPSecret.of("user-3")) {
		t.Errorf("decrypted with a foreign value: %v", err)
	}
	if fileState(t, path) != stateEncrypted {
		t.Error("the refused command changed the key file")
	}

	// Nor does a start take anything over when the check was removed or changed.
	for _, change := range []string{"DELETE FROM settings WHERE `key`=?", "INSERT INTO settings (`value`, `key`) VALUES ('enc:v1:" + strings.Repeat("A", 40) + "', ?) ON DUPLICATE KEY UPDATE `value`=VALUES(`value`)"} {
		d.MustExec(change, checkRow)
		if err := Lost(ctx, d, path, nil, func() (string, string, error) { return "", "", errors.New("no") }, io.Discard); err == nil || !strings.Contains(err.Error(), "isn't lost") {
			t.Errorf("the key counts as lost: %v", err)
		}
		mustStart(t, d, path).Close()
		if v := stored(t, d, TOTPSecret, "user-3"); v != "ATTACKERSECRET" {
			t.Error("the readable value was encrypted by the start")
		}
		if got, err := readCheck(ctx, d, k); got != fitYes || err != nil {
			t.Errorf("the check wasn't repaired: %v %v", got, err)
		}
	}

	// Only the admin's command takes readable values over, and says which.
	said = captureLog(t)
	if err := Encrypt(ctx, d, path, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(said(), "taking over 1 readable values, as told: "+TOTPSecret.of("user-3")) {
		t.Errorf("it doesn't say what it took over: %s", said())
	}
	if v, err := k.Open(TOTPSecret, "user-3", stored(t, d, TOTPSecret, "user-3")); err != nil || string(v) != "ATTACKERSECRET" {
		t.Errorf("after the command: %q %v", v, err)
	}
	_ = all
}

func captureLog(t *testing.T) func() string {
	var mu sync.Mutex
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(writer(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}))
	t.Cleanup(func() { log.SetOutput(old) })
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return buf.String()
	}
}

type writer func([]byte) (int, error)

func (w writer) Write(p []byte) (int, error) { return w(p) }

func TestGoingBackAndForwardAgain(t *testing.T) {
	smallBatches(t)
	d, all := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	before := everything(t, d)
	k := mustStart(t, d, path)
	if err := Decrypt(ctx, d, path, io.Discard); err == nil || !strings.Contains(err.Error(), "stop it first") {
		t.Fatalf("decrypted under a running server: %v", err)
	}
	k.Close()

	for round := range 2 {
		if err := Decrypt(ctx, d, path, io.Discard); err != nil {
			t.Fatal(err)
		}
		if got := everything(t, d); got != before {
			t.Fatalf("round %d: the database isn't what it was", round)
		}
		if fileState(t, path) != stateReadable {
			t.Fatal("the next start would refuse the readable values")
		}
	}

	// The older version adds a device, then comes the update.
	d.MustExec("INSERT INTO installations (id, device_name, client_public_key, server_private_key, server_public_key) VALUES ('new-device', 'PC', 'x', 'NEWKEY', 'y')")
	again := mustStart(t, d, path)
	if !again.equal(*k) {
		t.Error("another key was made")
	}
	allEncrypted(t, d, path, append(all, secret{DeviceKey, "new-device", "NEWKEY"}))
}

func TestAnInterruptedDecryptCanGoOnOrBeUndone(t *testing.T) {
	smallBatches(t)
	for _, c := range columns {
		t.Run(c.table+"."+c.name, func(t *testing.T) {
			d, all := oldDatabase(t)
			before := everything(t, d)
			path := filepath.Join(t.TempDir(), "storage.key")
			mustStart(t, d, path).Close()
			interrupt := func() {
				t.Helper()
				repair := failAt(d, c, halfway(c, all))
				defer repair()
				if err := Decrypt(ctx, d, path, io.Discard); err == nil || !strings.Contains(err.Error(), "interrupted") {
					t.Fatalf("the test doesn't interrupt: %v", err)
				}
				if n := intact(t, d, path, all); n == 0 || c != TOTPSecret && n == len(all) {
					t.Fatalf("%d of %d encrypted, that isn't halfway", n, len(all))
				}
			}
			interrupt()
			mustStart(t, d, path).Close()
			allEncrypted(t, d, path, all)
			interrupt()
			if err := Decrypt(ctx, d, path, io.Discard); err != nil || everything(t, d) != before {
				t.Fatalf("going on: %v, or the database isn't what it was", err)
			}
		})
	}
}

// One damaged value doesn't keep anyone from going back, and the update after it
// still knows the key.
func TestGoingBackWithADamagedValue(t *testing.T) {
	d, all := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	mustStart(t, d, path).Close()
	put(t, d, DeviceKey, "device-1", flip(stored(t, d, DeviceKey, "device-1")))
	if err := Decrypt(ctx, d, path, io.Discard); err == nil {
		t.Fatal("the damaged value isn't reported")
	}
	rest := slices.DeleteFunc(slices.Clone(all), func(s secret) bool { return s.c == DeviceKey && s.row == "device-1" })
	if n := intact(t, d, path, rest); n != 0 {
		t.Fatalf("%d values are still encrypted", n)
	}
	mustStart(t, d, path).Close()
	allEncrypted(t, d, path, rest)
}

func TestABackupFromBeforeTheEncryption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "storage.key")
	d, _ := oldDatabase(t)
	mustStart(t, d, path).Close()

	d, all := oldDatabase(t) // the restored one
	before := everything(t, d)
	if _, err := Start(ctx, d, path); !errors.Is(err, errOldState) {
		t.Fatalf("start with the old backup: %v", err)
	}
	if everything(t, d) != before {
		t.Error("the refused start changed the database")
	}
	// "check" also looks at it before anything has brought its tables up to date.
	d.MustExec("RENAME TABLE user_config_keys TO away")
	if err := Check(ctx, d, path, io.Discard); !errors.Is(err, errOldState) {
		t.Errorf("check of the old backup: %v", err)
	}
	d.MustExec("RENAME TABLE away TO user_config_keys")
	if err := Encrypt(ctx, d, path, io.Discard); err != nil {
		t.Fatal(err)
	}
	mustStart(t, d, path)
	allEncrypted(t, d, path, all)
}

// The backup is restored into the database that is there. That leaves the table that
// the backup doesn't have, and it must not pass for an encrypted database: the
// server would start and refuse everyone's 2FA.
func TestABackupFromBeforeTheEncryptionOverANewerDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "storage.key")
	d, _ := oldDatabase(t)
	mustStart(t, d, path).Close()
	left := stored(t, d, ConfigKey, "user-0")

	d, all := oldDatabase(t)
	d.MustExec("DELETE FROM schema_migrations WHERE filename LIKE '028%'")
	d.MustExec("INSERT INTO user_config_keys (user_id, encrypted_key) VALUES ('user-0', ?)", left)
	if err := db.MigrateDir(d, os.Getenv("PROIDENTITY_TEST_MIGRATIONS")); err != nil { // as every start does
		t.Fatal(err)
	}
	if _, err := Start(ctx, d, path); !errors.Is(err, errOldState) {
		t.Fatalf("start with the old backup: %v", err)
	}
	if err := Encrypt(ctx, d, path, io.Discard); err != nil {
		t.Fatal(err)
	}
	mustStart(t, d, path)
	allEncrypted(t, d, path, all)
}

// Migration 028 may run again on a database that is encrypted, for example when the
// note that it ran couldn't be stored. The keys in its table are the only ones then.
func TestTheMigrationNeverDeletesAKeyInUse(t *testing.T) {
	smallBatches(t)
	for _, when := range []string{"encrypted", "start interrupted", "decrypt interrupted"} {
		t.Run(when, func(t *testing.T) {
			d, all := oldDatabase(t)
			path := filepath.Join(t.TempDir(), "storage.key")
			repair := func() {}
			if when == "start interrupted" {
				repair = failAt(d, ConfigKey, halfway(ConfigKey, all))
			}
			k, err := Start(ctx, d, path)
			k.Close()
			if when == "decrypt interrupted" {
				repair = failAt(d, ConfigKey, halfway(ConfigKey, all))
				err = Decrypt(ctx, d, path, io.Discard)
			}
			if (err != nil) != (when != "encrypted") {
				t.Fatal(err)
			}
			repair()
			var before, after int
			if err := d.Get(&before, "SELECT COUNT(*) FROM user_config_keys"); err != nil || before == 0 || before == perColumn != (when == "encrypted") {
				t.Fatalf("%d keys are encrypted, %v", before, err)
			}
			for range 2 {
				d.MustExec("DELETE FROM schema_migrations WHERE filename LIKE '028%'")
				if err := db.MigrateDir(d, os.Getenv("PROIDENTITY_TEST_MIGRATIONS")); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.Get(&after, "SELECT COUNT(*) FROM user_config_keys"); err != nil || after != before {
				t.Errorf("%d of %d keys are left, %v", after, before, err)
			}
			mustStart(t, d, path)
			allEncrypted(t, d, path, all)
		})
	}
}

// After an interruption "encrypt" has changed nothing, so that no start finds the
// database half done. Nor does the key file ever say that readable values are fine:
// a start would then also take over what someone put in meanwhile.
func TestAnInterruptedEncryptChangesNothing(t *testing.T) {
	smallBatches(t)
	check := Column{table: "settings", name: "value", id: "key"}
	for _, c := range append([]Column{check}, columns...) {
		t.Run(c.table+"."+c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "storage.key")
			d, _ := oldDatabase(t)
			mustStart(t, d, path).Close()
			d, all := oldDatabase(t) // the restored backup
			if c == check {
				d.MustExec("INSERT INTO settings (`key`, `value`) VALUES (?, '')", checkRow)
			}
			row := checkRow
			if c != check {
				row = halfway(c, all)
			}
			before := everything(t, d)
			// The key file can't be written meanwhile. So it says the same at any moment,
			// whenever a crash comes.
			if err := os.MkdirAll(filepath.Join(path+".new", "x"), 0o700); err != nil {
				t.Fatal(err)
			}
			repair := failAt(d, c, row)
			err := Encrypt(ctx, d, path, io.Discard)
			repair()
			if err == nil || !strings.Contains(err.Error(), "interrupted") {
				t.Fatalf("the test doesn't interrupt: %v", err)
			}
			if !strings.Contains(err.Error(), "run the command again") {
				t.Errorf("it doesn't say what to do: %v", err)
			}
			if everything(t, d) != before {
				t.Error("the database is half done")
			}
			if _, err := Start(ctx, d, path); !errors.Is(err, errOldState) {
				t.Errorf("the next start: %v", err)
			}
			if err := Encrypt(ctx, d, path, io.Discard); err != nil {
				t.Fatal(err)
			}
			allEncrypted(t, d, path, all)
		})
	}
}

// A new database next to an old key file: nothing in it could be foreign.
func TestANewEmptyDatabaseUsesTheKeyThatIsThere(t *testing.T) {
	d, _ := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	k := mustStart(t, d, path)
	d, _ = oldDatabase(t)
	for _, table := range []string{"users", "wg_servers", "installations", "openvpn_profiles", "wireguard_profiles", "settings"} {
		d.MustExec("DELETE FROM " + table)
	}
	if again := mustStart(t, d, path); !again.equal(*k) {
		t.Error("another key was made")
	}
	if got, err := readCheck(ctx, d, k); got != fitYes || err != nil {
		t.Errorf("the database doesn't know its key: %v %v", got, err)
	}
}

func TestLostKey(t *testing.T) {
	d, _ := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	d.MustExec("INSERT INTO users (id, username, email, password_hash, totp_enabled, setup_complete) VALUES ('plain', 'plain', 'plain', 'hash', 0, 1)")
	d.MustExec("INSERT INTO user_configs (id, user_id, name, encrypted_content) VALUES ('c', 'user-0', 'home', 'x')")
	elsewhere := filepath.Join(t.TempDir(), "elsewhere.key")
	pairs := 0
	pair := func() (string, string, error) {
		pairs++
		return fmt.Sprint("NEWPRIVATE", pairs), fmt.Sprint("newpublic", pairs), nil
	}
	var said strings.Builder
	lost := func() error { return Lost(ctx, d, path, []string{path, elsewhere}, pair, &said) }

	if err := lost(); err == nil {
		t.Error("nothing is encrypted yet, and it did something")
	}
	first := mustStart(t, d, path)
	if err := lost(); err == nil {
		t.Error("did something under a running server")
	}
	first.Close()
	before := everything(t, d)
	if err := lost(); err == nil {
		t.Error("the key is there, and it did something")
	}
	good, _ := os.ReadFile(path)
	os.WriteFile(path, good[:len(good)-9], 0o600)
	if err := lost(); err == nil {
		t.Error("a damaged file counts as a lost key")
	}
	// Some values damaged, but the key is right.
	os.WriteFile(path, good, 0o600)
	kept := stored(t, d, DeviceKey, "device-1")
	put(t, d, DeviceKey, "device-1", flip(kept))
	if err := lost(); err == nil {
		t.Error("one damaged value counts as a lost key")
	}
	put(t, d, DeviceKey, "device-1", kept)
	// The right key, or a damaged file that could be it, is where another setting
	// says, and not where the server looks.
	for name, text := range map[string][]byte{"the right key": good, "a damaged file": good[:len(good)-9]} {
		os.Remove(path)
		os.WriteFile(elsewhere, text, 0o600)
		if err := lost(); err == nil || !strings.Contains(err.Error(), elsewhere) {
			t.Errorf("%s in another place counts as a lost key: %v", name, err)
		}
	}
	if everything(t, d) != before {
		t.Fatal("a refused command changed the database")
	}
	os.WriteFile(elsewhere, keyFile{key: newKey(), state: stateEncrypted}.text(), 0o600) // doesn't fit

	// A foreign file is in its place.
	if err := writeFile(path, keyFile{key: newKey(), state: stateEncrypted}); err != nil {
		t.Fatal(err)
	}
	foreign, _ := os.ReadFile(path)
	if err := lost(); err != nil {
		t.Fatal(err)
	}
	if want := "No key that fits this database is in " + path + " or " + elsewhere + "."; !strings.Contains(said.String(), want) {
		t.Errorf("it doesn't say where it looked: %s", said.String())
	}
	aside, _ := filepath.Glob(path + ".unused-*")
	if len(aside) != 1 {
		t.Fatalf("the foreign file is gone: %v", aside)
	}
	if text, _ := os.ReadFile(aside[0]); string(text) != string(foreign) {
		t.Error("the foreign file was changed")
	}

	k := mustStart(t, d, path)
	if k.equal(*first) {
		t.Error("no new key")
	}
	if err := Check(ctx, d, path, io.Discard); err != nil {
		t.Errorf("after the new start: %v", err)
	}
	count := func(query string) (n int) {
		t.Helper()
		if err := d.Get(&n, query); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count("SELECT COUNT(*) FROM users WHERE totp_enabled=0 AND setup_complete=0 AND token_version=1 AND totp_secret IS NULL AND config_key IS NULL"); n != perColumn {
		t.Errorf("%d people set up 2FA again, want %d", n, perColumn)
	}
	if n := count("SELECT COUNT(*) FROM users WHERE id='plain' AND setup_complete=1"); n != 1 {
		t.Error("someone without 2FA has to set the account up again")
	}
	if n := count("SELECT COUNT(*) FROM installations") + count("SELECT COUNT(*) FROM user_configs") + count("SELECT COUNT(*) FROM user_config_keys"); n != 0 {
		t.Errorf("%d devices and personal profiles are left that nobody can use", n)
	}
	if n := count("SELECT COUNT(*) FROM openvpn_profiles") + count("SELECT COUNT(*) FROM wireguard_profiles"); n != 2*perColumn {
		t.Errorf("%d assigned profiles are left", n)
	}
	for i := range perColumn {
		private, err := k.Open(ServerKey, fmt.Sprint("server-", i), stored(t, d, ServerKey, fmt.Sprint("server-", i)))
		public := stored(t, d, Column{table: "wg_servers", name: "public_key", id: "id"}, fmt.Sprint("server-", i))
		if err != nil || strings.TrimPrefix(string(private), "NEWPRIVATE") != strings.TrimPrefix(public, "newpublic") {
			t.Errorf("server %d: key pair %q %q %v", i, private, public, err)
		}
	}
	if v := stored(t, d, ServerKey, "external"); v != "" {
		t.Error("the external server got a key")
	}
}

// A start waits for another one that is at work, and gives up at some point.
func TestAStartWaitsForAnotherOne(t *testing.T) {
	d, _ := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	work, err := startWork(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	old := lockWait
	lockWait = time.Second
	defer func() { lockWait = old }()
	if _, err := Start(ctx, d, path); err == nil || !strings.Contains(err.Error(), "another server") {
		t.Errorf("start while another one works: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("it made a key meanwhile")
	}
	work.close()
	mustStart(t, d, path)
}

// A column that sounds like a secret is either encrypted or explained here and in
// docs/storage-key.md, so that a new one isn't forgotten.
func TestEverySecretColumnIsKnown(t *testing.T) {
	d, _ := oldDatabase(t)
	known := map[string]string{
		"users.password_hash":             "a bcrypt hash",
		"users.token_version":             "a number",
		"users.must_change_password":      "a switch",
		"user_configs.encrypted_content":  "encrypted with user_config_keys.encrypted_key",
		"users.config_key":                "for older versions, empty while the database is encrypted",
		"passkeys.public_key":             "public",
		"passkeys.credential_id":          "public",
		"sessions.client_public_key":      "public",
		"wg_servers.public_key":           "public",
		"installations.client_public_key": "public",
		"installations.server_public_key": "public",
		"revoked_tokens.token_hash":       "a SHA-256 hash",
		"openvpn_profiles.auth_user_pass": "a switch",
		"settings.key":                    "a name",
		"notification_outbox.group_key":   "a name",
	}
	for _, c := range columns {
		known[c.table+"."+c.name] = "encrypted"
	}
	var all []string
	if err := d.Select(&all, "SELECT CONCAT(TABLE_NAME, '.', COLUMN_NAME) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()"); err != nil {
		t.Fatal(err)
	}
	suspicious := regexp.MustCompile(`secret|key|pass|token|private|encrypted|config|credential|psk|shared_|hash|pin$|seed`)
	for _, column := range all {
		if suspicious.MatchString(strings.SplitN(column, ".", 2)[1]) && known[column] == "" {
			t.Errorf("%s: encrypt it (columns.go) or say here and in docs/storage-key.md why not", column)
		}
	}
	// And the widened ones kept their character set.
	var other []string
	if err := d.Select(&other, `SELECT c.COLUMN_NAME FROM information_schema.COLUMNS c JOIN information_schema.COLUMNS u
		ON u.TABLE_SCHEMA=c.TABLE_SCHEMA AND u.TABLE_NAME='users' AND u.COLUMN_NAME='username'
		WHERE c.TABLE_SCHEMA=DATABASE() AND c.TABLE_NAME='users' AND c.COLUMN_NAME LIKE 'totp%secret' AND c.COLLATION_NAME<>u.COLLATION_NAME`); err != nil || len(other) > 0 {
		t.Errorf("another collation: %v %v", other, err)
	}
}
