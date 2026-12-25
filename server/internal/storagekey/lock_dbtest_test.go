//go:build dbtest

package storagekey

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/db"
)

// line is the network between a server and the database.
type line struct {
	to string
	net.Listener

	mu     sync.Mutex
	open   []net.Conn
	broken bool
	delay  time.Duration // on the way to the database
}

// late is the database's end of a line.
type late struct {
	net.Conn
	on *line
}

func (w late) Write(p []byte) (int, error) {
	w.on.mu.Lock()
	delay := w.on.delay
	w.on.mu.Unlock()
	time.Sleep(delay)
	return w.Conn.Write(p)
}

// connection is a pool of a server's own, through a line that a test can cut.
func connection(t *testing.T) (*sqlx.DB, *line) {
	t.Helper()
	cfg, err := mysql.ParseDSN(os.Getenv("PROIDENTITY_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	l := &line{to: cfg.Addr}
	if l.Listener, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); l.cut() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go l.carry(c)
		}
	}()
	cfg.Addr = l.Addr().String()
	d, err := db.Open(cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, l
}

func (l *line) carry(c net.Conn) {
	out, err := net.Dial("tcp", l.to)
	l.mu.Lock()
	if err != nil || l.broken {
		l.mu.Unlock()
		c.Close()
		if err == nil {
			out.Close()
		}
		return
	}
	l.open = append(l.open, c, out)
	l.mu.Unlock()
	go func() { _, _ = io.Copy(late{out, l}, c); out.Close(); c.Close() }()
	_, _ = io.Copy(c, out)
	out.Close()
	c.Close()
}

// cut ends all connections, and nobody gets a new one until repair. To the
// database this looks like a server that crashed, and to a server like a MariaDB
// that is restarting.
func (l *line) cut() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.broken = true
	for _, c := range l.open {
		c.Close()
	}
	l.open = nil
}

func (l *line) repair() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.broken = false
}

// quick makes servers look after their place all the time.
func quick(t *testing.T, settle time.Duration) {
	b, r, s := beat, retry, Settle
	beat, retry, Settle = 100*time.Millisecond, 100*time.Millisecond, settle
	t.Cleanup(func() { beat, retry, Settle = b, r, s })
}

func within(t *testing.T, what string, limit time.Duration, true_ func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); !true_(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within %v: %s", limit, what)
		}
	}
}

func free(d *sqlx.DB) bool { return noServer(ctx, d) == nil }

// Each of the commands that change the database, on a key file of its own folder:
// only the database can tell them that a server is running.
func commands(d *sqlx.DB, path string) map[string]func() error {
	return map[string]func() error{
		"encrypt": func() error { return Encrypt(ctx, d, path, io.Discard) },
		"decrypt": func() error { return Decrypt(ctx, d, path, io.Discard) },
		"lost": func() error {
			return Lost(ctx, d, path, nil, func() (string, string, error) { return "PRIVATE", "public", nil }, io.Discard)
		},
	}
}

// refused checks that no command does anything.
func refused(t *testing.T, d *sqlx.DB, path string) {
	t.Helper()
	before := everything(t, d)
	for name, run := range commands(d, path) {
		if err := run(); err == nil || !strings.Contains(err.Error(), "a server is running with this database: stop it first") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if everything(t, d) != before {
		t.Error("something was changed")
	}
}

func copyOf(t *testing.T, path string) string {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "storage.key")
	if err := os.WriteFile(other, text, 0o600); err != nil {
		t.Fatal(err)
	}
	return other
}

// A running server is noticed wherever its key is, also the second one of two.
func TestCommandsNoticeEveryRunningServer(t *testing.T) {
	d, all := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	first := mustStart(t, d, path)
	other := copyOf(t, path)
	refused(t, d, other)
	refused(t, d, filepath.Join(t.TempDir(), "storage.key")) // no key there: it looks lost

	// Servers don't keep each other from starting. Whoever stops first, the other
	// one still counts.
	second := mustStart(t, d, copyOf(t, path))
	first.Close()
	refused(t, d, other)
	third := mustStart(t, d, path)
	second.Close()
	refused(t, d, other)
	third.Close()
	if err := Check(ctx, d, other, io.Discard); err != nil {
		t.Error(err)
	}
	allEncrypted(t, d, other, all)
	if err := Decrypt(ctx, d, other, io.Discard); err != nil {
		t.Errorf("with all servers stopped: %v", err)
	}
}

func TestAServerThatCrashedKeepsNoLock(t *testing.T) {
	d, _ := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	server, line := connection(t)
	old := beat
	beat = time.Hour // a crashed server doesn't look after anything
	defer func() { beat = old }()
	k := mustStart(t, server, path)
	if free(d) {
		t.Fatal("the server has no place")
	}
	line.cut()
	within(t, "the place of a crashed server is free", 5*time.Second, func() bool { return free(d) })
	begin := time.Now()
	mustStart(t, d, copyOf(t, path)).Close()
	if took := time.Since(begin); took > 5*time.Second {
		t.Errorf("the next start took %v", took)
	}
	line.repair()
	k.Close()
}

// When a server or a command has ended, the next one can start at once, and the
// connection with its short idle limit isn't used for anything else.
func TestAClosedSessionLeavesNothing(t *testing.T) {
	d, _ := oldDatabase(t)
	far, line := connection(t)
	s, err := takePlace(ctx, far)
	if err != nil {
		t.Fatal(err)
	}
	line.mu.Lock()
	line.delay = 300 * time.Millisecond
	line.mu.Unlock()
	s.close()
	if !free(d) {
		t.Error("the place is still taken")
	}

	for range 5 {
		s, err := takePlace(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		s.close()
		var limits []int
		for range 3 {
			conn, err := d.Connx(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			var limit int
			if err := conn.GetContext(ctx, &limit, "SELECT @@SESSION.wait_timeout"); err != nil {
				t.Fatal(err)
			}
			limits = append(limits, limit)
		}
		if slices.Contains(limits, idleLimit) {
			t.Fatalf("idle limits of the other connections: %v", limits)
		}
	}
}

// The machine is gone without a word: the database keeps the connection open.
func TestAMachineThatIsGoneKeepsNoLock(t *testing.T) {
	d, _ := oldDatabase(t)
	old := idleLimit
	idleLimit = 2
	defer func() { idleLimit = old }()
	for name, take := range map[string]func() (*session, error){
		"a server's place": func() (*session, error) { return takePlace(ctx, d) },
		"the work lock":    func() (*session, error) { return startWork(ctx, d) },
	} {
		s, err := take()
		if err != nil {
			t.Fatal(err)
		}
		used := func() bool {
			used, err := isLocked(ctx, d, s.locks[0])
			if err != nil {
				t.Fatal(err)
			}
			return used
		}
		if !used() {
			t.Fatalf("%s isn't taken", name)
		}
		within(t, name+" is free", 10*time.Second, func() bool { return !used() })
		s.close()
	}
	// While it runs, a server says something often enough.
	quick(t, 0)
	mustStart(t, d, filepath.Join(t.TempDir(), "storage.key"))
	time.Sleep(3500 * time.Millisecond)
	if free(d) {
		t.Error("a running server has lost its place")
	}
}

// After a restart of MariaDB a server has its place back within moments, and a
// command that comes just then gives it the time.
func TestAServerGetsItsPlaceBack(t *testing.T) {
	d, all := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	quick(t, 2*time.Second)
	server, line := connection(t)
	k := mustStart(t, server, path)
	other := copyOf(t, path)
	said := captureLog(t)
	for name, run := range commands(d, other) {
		line.cut()
		within(t, "the place is lost", 5*time.Second, func() bool { return free(d) })
		time.AfterFunc(500*time.Millisecond, line.repair)
		if err := run(); err == nil || !strings.Contains(err.Error(), "a server is running with this database") {
			t.Errorf("%s: %v", name, err)
		}
	}
	allEncrypted(t, d, path, all)
	if n := strings.Count(said(), "is back"); n != 3 {
		t.Errorf("the log says %d times that the connection is back: %s", n, said())
	}
	if v, err := k.Open(TOTPSecret, "user-0", stored(t, d, TOTPSecret, "user-0")); err != nil || string(v) != "TOTPSECRET-0" {
		t.Errorf("the server can't go on: %v", err)
	}
	select {
	case err := <-k.Gone():
		t.Errorf("the server has to end: %v", err)
	default:
	}

	// Someone else ends just this connection, and all others stay.
	var id int64
	if err := d.Get(&id, "SELECT IS_USED_LOCK("+lockName+")", placeName(0)); err != nil {
		t.Fatal(err)
	}
	d.MustExec(fmt.Sprint("KILL ", id))
	within(t, "the place is taken again", 5*time.Second, func() bool {
		var now *int64
		return d.Get(&now, "SELECT IS_USED_LOCK("+lockName+")", placeName(0)) == nil && now != nil && *now != id
	})
}

// A server that was cut off from the database for longer finds a command at work, or
// what it has done. Its key may be the wrong one now, so it stores nothing more.
func TestAServerEndsAfterACommandChangedTheDatabase(t *testing.T) {
	for _, at := range []string{"while it works", "decrypt", "decrypt with a damaged value", "decrypt, interrupted", "lost", "nothing"} {
		t.Run(at, func(t *testing.T) {
			d, _ := oldDatabase(t)
			path := filepath.Join(t.TempDir(), "storage.key")
			quick(t, 0)
			server, line := connection(t)
			k := mustStart(t, server, path)
			line.cut()
			within(t, "the place is lost", 5*time.Second, func() bool { return free(d) })
			other := copyOf(t, path)
			switch at {
			case "while it works":
				work, err := startCommand(ctx, d, io.Discard)
				if err != nil {
					t.Fatal(err)
				}
				defer work.close()
			case "decrypt":
				if err := Decrypt(ctx, d, other, io.Discard); err != nil {
					t.Fatal(err)
				}
			case "decrypt with a damaged value":
				put(t, d, DeviceKey, "device-1", flip(stored(t, d, DeviceKey, "device-1")))
				_ = Decrypt(ctx, d, other, io.Discard)
			case "decrypt, interrupted":
				defer failAt(d, TOTPSecret, "user-0")()
				if err := Decrypt(ctx, d, other, io.Discard); err == nil {
					t.Fatal("the test doesn't interrupt")
				}
			case "lost":
				if err := commands(d, filepath.Join(t.TempDir(), "storage.key"))["lost"](); err != nil {
					t.Fatal(err)
				}
			case "nothing": // a command that had nothing to do is no reason to end
				if err := Encrypt(ctx, d, other, io.Discard); err != nil {
					t.Fatal(err)
				}
			}
			line.repair()
			if at == "nothing" {
				within(t, "the place is taken again", 5*time.Second, func() bool { return !free(d) })
				if _, err := k.Seal(DeviceKey, "x", []byte("x")); err != nil {
					t.Error(err)
				}
				return
			}
			select {
			case err := <-k.Gone():
				if !errors.Is(err, errGone) {
					t.Error(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the server goes on")
			}
			if _, err := k.Seal(DeviceKey, "x", []byte("x")); !errors.Is(err, errGone) {
				t.Errorf("it still encrypts with its key: %v", err)
			}
			if !free(d) {
				t.Error("it has a place again")
			}
		})
	}
}

// The same moment, only that the command has not looked for servers yet: it must not
// find the place free while the server takes it.
func TestAServerComesBackOnlyWhenNobodyIsAtWork(t *testing.T) {
	d, _ := oldDatabase(t)
	quick(t, 0)
	server, line := connection(t)
	k := mustStart(t, server, filepath.Join(t.TempDir(), "storage.key"))
	line.cut()
	within(t, "the place is lost", 5*time.Second, func() bool { return free(d) })
	work, err := startWork(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	line.repair()
	for end := time.Now().Add(2500 * time.Millisecond); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if !free(d) {
			t.Fatal("the server took a place while someone was at work")
		}
	}
	work.close()
	within(t, "the place is taken again", 5*time.Second, func() bool { return !free(d) })
	if _, err := k.Seal(DeviceKey, "x", []byte("x")); err != nil {
		t.Error(err)
	}
}

// A server that comes back while a command is just ending goes on, when nothing was
// changed. One lock is free a moment before the other one.
func TestAServerComesBackWhileACommandEnds(t *testing.T) {
	d, _ := oldDatabase(t)
	quick(t, 0)
	server, line := connection(t)
	k := mustStart(t, server, filepath.Join(t.TempDir(), "storage.key"))
	line.cut()
	within(t, "the place is lost", 5*time.Second, func() bool { return free(d) })
	far, slow := connection(t)
	work, err := startCommand(ctx, far, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	slow.mu.Lock()
	slow.delay = 300 * time.Millisecond
	slow.mu.Unlock()
	go work.close()
	within(t, "one lock is free", 10*time.Second, func() bool {
		for _, name := range []string{workLock, commandLock} {
			if used, err := isLocked(ctx, d, name); err == nil && !used {
				return true
			}
		}
		return false
	})
	line.repair()
	within(t, "the place is taken again", 10*time.Second, func() bool { return !free(d) })
	if _, err := k.Seal(DeviceKey, "x", []byte("x")); err != nil {
		t.Error(err)
	}
}

// While a command works, no server starts, wherever its key is.
func TestNoServerStartsUnderACommand(t *testing.T) {
	d, _ := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	mustStart(t, d, path).Close()
	work, err := startCommand(ctx, d, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	old := lockWait
	lockWait = 0
	defer func() { lockWait = old }()
	if k, err := Start(ctx, d, path); err == nil || !strings.Contains(err.Error(), "storage-key command is still at work") {
		k.Close()
		t.Errorf("start under a command: %v", err)
	}
	work.close()
	mustStart(t, d, path)
}

// What a command changes goes through the connection that has the lock, so without
// the lock it can't change anything any more.
func TestACommandWithoutItsLockStops(t *testing.T) {
	d, all := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	mustStart(t, d, path).Close()
	cut, line := connection(t)
	work, err := startCommand(ctx, cut, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer work.close()
	file, _ := readFile(path)
	line.cut()
	line.repair()
	if _, err := TOTPSecret.each(ctx, work, file.key.toReadable(TOTPSecret)); err == nil {
		t.Error("it goes on over another connection")
	}
	allEncrypted(t, d, path, all)
}
