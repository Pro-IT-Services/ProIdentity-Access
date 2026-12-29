package notify

import (
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
)

func TestBurstCountsWithinTheWindow(t *testing.T) {
	s := New(nil, nil, nil)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	if s.Burst("fail|u", 3, time.Minute) || s.Burst("fail|u", 3, time.Minute) {
		t.Fatal("reached too early")
	}
	if !s.Burst("fail|u", 3, time.Minute) {
		t.Fatal("third attempt not reported")
	}
	now = now.Add(2 * time.Minute)
	if s.Burst("fail|u", 3, time.Minute) {
		t.Fatal("old attempts still count")
	}
}

// Anyone can make counters keyed by address. Filling them up must not reset the
// count of guesses against an account.
func TestFloodingAddressCountersKeepsAccountCounters(t *testing.T) {
	s := New(nil, nil, nil)
	s.Burst("fail|victim", 3, 10*time.Minute)
	s.Burst("fail|victim", 3, 10*time.Minute)
	for i := 0; i < maxBursts*3; i++ {
		s.Burst(fmt.Sprintf("%sunknown|%d", AddressCounter, i), 10, 10*time.Minute)
	}
	if len(s.bursts) > maxBursts+1 {
		t.Fatalf("counters grow without limit: %d", len(s.bursts))
	}
	if !s.Burst("fail|victim", 3, 10*time.Minute) {
		t.Fatal("the account's count was thrown away")
	}
}

func TestEveryEventHasATitleAndCategory(t *testing.T) {
	for kind, d := range definitions {
		if d.title == "" || d.category == "" {
			t.Errorf("%s is incomplete: %+v", kind, d)
		}
	}
	if !definitions[UnknownNames].outsider {
		t.Error("unknown names must count against the cap")
	}
}

// Messages that go out whatever happens (Important) don't use up the limit of the other security alerts. One person who causes
// many of them could otherwise silence "Account locked".
func TestImportantLeavesRoomForOthers(t *testing.T) {
	rows := &outbox{}
	sql.Register("outbox", rows)
	db, err := sql.Open("outbox", "")
	if err != nil {
		t.Fatal(err)
	}
	s := New(sqlx.NewDb(db, "mysql"), func(string) string { return "true" }, nil)
	locked := func() bool {
		before := len(*rows)
		d := definitions[AccountLocked]
		if err := s.enqueue(AccountLocked, d, d.title, "", fmt.Sprint("locked ", before)); err != nil {
			t.Fatal(err)
		}
		return len(*rows) > before && (*rows)[len(*rows)-1][1] == string(AccountLocked)
	}
	for range hourlyCap {
		if err := s.Important("Rights have changed", nil, []string{"u1"}); err != nil {
			t.Fatal(err)
		}
	}
	for n := range hourlyCap {
		if !locked() {
			t.Fatalf("%d alerts and %d other messages, and the next alert isn't sent", n, hourlyCap)
		}
	}
	if locked() {
		t.Error("the alerts have no limit of their own any more")
	}
}

// outbox answers the questions of enqueue and Important as MariaDB does, from the rows that were put in: id, event, group_key,
// category and the rest.
type outbox [][]driver.Value

func (o *outbox) Open(string) (driver.Conn, error)       { return conn{o, ""}, nil }
func (c conn) Prepare(query string) (driver.Stmt, error) { return conn{c.o, query}, nil }
func (c conn) Close() error                              { return nil }
func (c conn) Begin() (driver.Tx, error)                 { return nil, driver.ErrSkip }
func (c conn) NumInput() int                             { return -1 }
func (c conn) Exec(a []driver.Value) (driver.Result, error) {
	if !strings.HasPrefix(c.query, "INSERT") {
		return driver.RowsAffected(0), nil
	}
	*c.o = append(*c.o, a)
	return driver.RowsAffected(1), nil
}

type conn struct {
	o     *outbox
	query string
}

func (c conn) Query(a []driver.Value) (driver.Rows, error) {
	n := int64(0)
	for _, r := range *c.o {
		if strings.Contains(c.query, "category = 'security'") && r[3] == "security" && !(strings.Contains(c.query, "event <> ?") && r[1] == a[1]) ||
			strings.Contains(c.query, "event=?") && r[1] == a[0] {
			n++
		}
	}
	switch {
	case strings.Contains(c.query, "COUNT(*)"):
		return &answer{n}, nil
	case strings.Contains(c.query, "SELECT email FROM users"):
		return &answer{"admin@example.com"}, nil
	}
	return &answer{}, nil
}

type answer []driver.Value

func (r *answer) Columns() []string { return []string{"sent_at"} } // only one of them is read by its name
func (r *answer) Close() error      { return nil }
func (r *answer) Next(to []driver.Value) error {
	if len(*r) == 0 {
		return io.EOF
	}
	to[0], *r = (*r)[0], nil
	return nil
}
