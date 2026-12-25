package storagekey

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jmoiron/sqlx"
)

// Named locks in the database keep servers and commands apart, also on different
// machines or with different folders for the key. A lock belongs to a connection
// and ends with it. So a crash leaves nothing behind, but a server whose
// connection ends, for example with a restart of MariaDB, has to get its lock
// back. There are three kinds:
//
//   - workLock: whoever makes the key, changes the values or takes a place.
//   - A place for each running server. It has it for as long as it runs. Servers
//     don't keep each other from starting.
//   - commandLock: a command is changing the database.
//
// A command first gives a server that has just lost its connection the time to
// come back. Then it takes the work lock, and goes on only when no place is taken.
// From there on nobody gets a place: a server that starts waits, and one that
// still runs without its place finds the command, or what it did, and ends.
const (
	workLock    = "work"
	commandLock = "command"
	places      = 16
)

var (
	// idleLimit is after how many seconds MariaDB ends a connection with locks that
	// says nothing any more. Its usual limit is 8 hours, and for that long a machine
	// that lost its power would still count as a running server.
	idleLimit = 60
	// lockWait is how long a start waits for another one that is encrypting.
	lockWait = 5 * time.Minute
	// beat is how often a server looks after its place, answer how long the
	// database may take to answer, and retry the pause while the place is lost.
	beat   = 4 * time.Second
	answer = 4 * time.Second
	retry  = time.Second
	// Settle is how long a command waits for a server that is getting its place
	// back: longer than beat, answer and retry. Tests set it to nothing.
	Settle = 15 * time.Second
)

// lockName is the full name of a lock: they are the same for the whole MariaDB.
const lockName = "CONCAT('proidentity-storage-key/', ?, '/', DATABASE())"

// session is a connection with locks. What a start or a command changes goes
// through the one that has the work lock: if that ends, so does the work, and
// nobody else gets the lock while it goes on.
type session struct {
	*sqlx.Conn
	locks []string
	tx    *sqlx.Tx // the open one, see transaction
}

func connect(ctx context.Context, db *sqlx.DB) (*session, error) {
	conn, err := db.Connx(ctx)
	if err != nil {
		return nil, fmt.Errorf("lock the database: %w", err)
	}
	s := &session{Conn: conn}
	if _, err := s.ExecContext(ctx, "SET SESSION wait_timeout="+strconv.Itoa(idleLimit)); err != nil {
		s.close()
		return nil, fmt.Errorf("lock the database: %w", err)
	}
	return s, nil
}

// lock waits for a lock and says whether it got it.
func (s *session) lock(ctx context.Context, name string, seconds int) (bool, error) {
	var got *int
	if err := s.GetContext(ctx, &got, "SELECT GET_LOCK("+lockName+", ?)", name, seconds); err != nil {
		return false, fmt.Errorf("lock the database: %w", err)
	}
	if got == nil {
		return false, errors.New("lock the database: it gives no locks")
	}
	if *got == 1 {
		s.locks = append(s.locks, name)
	}
	return *got == 1, nil
}

// holds reports whether the first lock is still there. It asks for the lock and
// not only for an answer: something between here and the database could have
// changed the connection. Asking also keeps the connection from being idle.
func (s *session) holds() bool {
	ctx, cancel := context.WithTimeout(context.Background(), answer)
	defer cancel()
	var mine *bool
	err := s.GetContext(ctx, &mine, "SELECT IS_USED_LOCK("+lockName+")=CONNECTION_ID()", s.locks[0])
	return err == nil && mine != nil && *mine
}

// transaction makes all changes of f or none. One inside of another belongs to it.
func (s *session) transaction(ctx context.Context, f func(tx *sqlx.Tx) error) error {
	if s.tx != nil {
		return f(s.tx)
	}
	tx, err := s.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	s.tx = tx
	defer func() { s.tx = nil }()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// close gives the locks free and ends the connection. MariaDB frees them by itself
// too, but only a moment later. The connection doesn't go back to the others: it
// has its own idle limit.
func (s *session) close() {
	ctx, cancel := context.WithTimeout(context.Background(), answer)
	defer cancel()
	// The work lock last: a server that comes back in between would otherwise still
	// find the command.
	for _, name := range slices.Backward(s.locks) {
		if _, err := s.ExecContext(ctx, "DO RELEASE_LOCK("+lockName+")", name); err != nil {
			break
		}
	}
	_ = s.Raw(func(any) error { return driver.ErrBadConn })
	_ = s.Conn.Close()
}

func isLocked(ctx context.Context, q sqlx.QueryerContext, name string) (bool, error) {
	var used bool
	if err := sqlx.GetContext(ctx, q, &used, "SELECT IS_USED_LOCK("+lockName+") IS NOT NULL", name); err != nil {
		return false, fmt.Errorf("lock the database: %w", err)
	}
	return used, nil
}

func placeName(i int) string { return "server-" + strconv.Itoa(i) }

// startWork takes the work lock, and waits for whoever has it.
func startWork(ctx context.Context, db *sqlx.DB) (*session, error) {
	s, err := connect(ctx, db)
	if err != nil {
		return nil, err
	}
	end := time.Now().Add(lockWait)
	for said := false; ; said = true {
		// In short turns: a limit for the time of one query would end a long one.
		got, err := s.lock(ctx, workLock, 2)
		if err == nil && got {
			return s, nil
		}
		if err == nil && time.Now().After(end) {
			err = errors.New("another server or a storage-key command is still at work in this database. Try again later")
		}
		if err != nil {
			s.close()
			return nil, err
		}
		if !said {
			log.Print("storage key: waiting for another server or a storage-key command that is at work in this database")
		}
	}
}

// startCommand is startWork for a command, which needs every server stopped.
func startCommand(ctx context.Context, db *sqlx.DB, out io.Writer) (*session, error) {
	if err := noServer(ctx, db); err != nil {
		return nil, err
	}
	if Settle > 0 {
		fmt.Fprintf(out, "Making sure that no server uses this database (%d seconds) ...\n", int(Settle.Seconds()))
		time.Sleep(Settle)
	}
	s, err := startWork(ctx, db)
	if err != nil {
		return nil, err
	}
	err = noServer(ctx, s)
	if err == nil {
		var got bool
		if got, err = s.lock(ctx, commandLock, 5); err == nil && !got {
			err = errors.New("another storage-key command is running")
		}
	}
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func noServer(ctx context.Context, q sqlx.QueryerContext) error {
	for i := range places {
		used, err := isLocked(ctx, q, placeName(i))
		if err != nil {
			return err
		}
		if used {
			return errors.New("a server is running with this database: stop it first. If its machine was switched off or cut off just now, try again in a minute")
		}
	}
	return nil
}

func takePlace(ctx context.Context, db *sqlx.DB) (*session, error) {
	s, err := connect(ctx, db)
	if err != nil {
		return nil, err
	}
	for i := range places {
		if got, err := s.lock(ctx, placeName(i), 0); err != nil {
			s.close()
			return nil, err
		} else if got {
			return s, nil
		}
	}
	s.close()
	return nil, fmt.Errorf("%d servers are running with this database already", places)
}

// errGone: while this server had no place, a command changed the database. Its key
// may not be the right one any more, so it must not store anything with it.
var errGone = errors.New("a storage-key command is changing the database, or has changed it, while this server was running without a connection to it")

// presence is a running server in its place.
type presence struct {
	db    *sqlx.DB
	check string   // as stored at the start. Every command that takes secrets away changes it
	place *session // nil while it is lost
	quit  chan struct{}
	leave sync.Once
	done  chan struct{}
	gone  chan error
	over  atomic.Bool
}

// enter takes a place for a server that has just checked its key. work is still
// locked, so nothing can have changed since.
func enter(ctx context.Context, db *sqlx.DB, work *session) (*presence, error) {
	check, err := storedCheck(ctx, work)
	if err != nil {
		return nil, err
	}
	place, err := takePlace(ctx, db)
	if err != nil {
		return nil, err
	}
	p := &presence{db: db, check: check, place: place, quit: make(chan struct{}), done: make(chan struct{}), gone: make(chan error, 1)}
	go p.keep()
	return p, nil
}

// keep looks after the place until the server ends.
func (p *presence) keep() {
	defer close(p.done)
	for wait := beat; ; {
		select {
		case <-p.quit:
			if p.place != nil {
				p.place.close()
			}
			return
		case <-time.After(wait):
		}
		if p.place != nil {
			if p.place.holds() {
				continue
			}
			log.Print("storage key: the connection to the database was lost, by which commands see that this server is running. Getting it back")
			p.place.close()
			p.place, wait = nil, retry
		}
		// As long as the database can't be reached, neither can a command. The
		// server goes on trying, as everywhere else.
		switch err := p.comeBack(); {
		case err == nil:
			log.Print("storage key: the connection to the database is back")
			wait = beat
		case errors.Is(err, errGone):
			p.over.Store(true)
			p.gone <- err
			return
		}
	}
}

// comeBack takes a place again, unless a command was faster.
func (p *presence) comeBack() error {
	ctx, cancel := context.WithTimeout(context.Background(), answer)
	defer cancel()
	work, err := connect(ctx, p.db)
	if err != nil {
		return err
	}
	defer work.close()
	if used, err := isLocked(ctx, work, commandLock); err != nil {
		return err
	} else if used {
		return errGone
	}
	if got, err := work.lock(ctx, workLock, 1); err != nil {
		return err
	} else if !got {
		return errors.New("someone else is at work") // the next try shows who
	}
	check, err := storedCheck(ctx, work)
	if err != nil {
		return err
	}
	if check != p.check {
		return errGone
	}
	p.place, err = takePlace(ctx, p.db)
	return err
}

func (p *presence) close() {
	p.leave.Do(func() { close(p.quit) })
	<-p.done
}
