// Package store keeps the log of remote management in the VPN server's database. Only a program
// with the tag remote has it and makes its table (docs/internal/remote-step1.md, 3.1 and 4.1).
package store

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"

	"github.com/jmoiron/sqlx"

	"proidentity/internal/db"
	"proidentity/remote/papers"
)

//go:embed schema
var schema embed.FS

// Migrate makes the tables, after those of the VPN server.
func Migrate(d *sqlx.DB) error {
	files, err := fs.Sub(schema, "schema")
	if err != nil {
		return err
	}
	return db.Migrate(d, files)
}

// Event is one line of the log: who did what with which device.
type Event struct {
	At       int64
	Kind     string
	Person   string // user ID. Empty: the device or the server did it
	Username string
	Computer string
	Agent    string
	Device   string
	Through  string // the device in between, if there is one
	Session  string
	Detail   string // English
	// Reason is what a person has typed. It stands in the log, but in no alert and in no message.
	Reason string
}

// detail is the column of this name.
type detail struct {
	Computer string `json:"computer,omitempty"`
	Session  string `json:"session,omitempty"`
	Through  string `json:"through,omitempty"`
	Words    string `json:"words,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

func Add(d *sqlx.DB, e Event) error {
	b, err := json.Marshal(detail{e.Computer, e.Session, e.Through, e.Detail, e.Reason})
	if err != nil {
		return err
	}
	_, err = d.Exec("INSERT INTO remote_events (at, kind, person, person_name, subject, subject_name, detail) VALUES (?, ?, NULLIF(?, ''), ?, ?, ?, ?)",
		e.At, e.Kind, e.Person, e.Username, e.Agent, e.Device, string(b))
	return err
}

// Events are the newest n lines before the line with this ID, or the newest of all with 0.
func Events(d *sqlx.DB, before int64, n int) ([]papers.LogEntry, error) {
	list, reasons, err := read(d, "?=0 OR id<?", n, before, before)
	for i, r := range reasons {
		if r != "" {
			list[i].Detail += fmt.Sprintf(", because: %q", r)
		}
	}
	return list, err
}

// Alerts are the newest n lines of these kinds after the line with this ID, and not older than since.
func Alerts(d *sqlx.DB, kinds []string, after, since int64, n int) ([]papers.Alert, error) {
	args := []any{after, since}
	for _, k := range kinds {
		args = append(args, k)
	}
	lines, _, err := read(d, "id>? AND at>? AND kind IN (?"+strings.Repeat(", ?", len(kinds)-1)+")", n, args...)
	list := make([]papers.Alert, len(lines))
	for i, l := range lines {
		list[i] = papers.Alert{ID: l.ID, At: l.At, Kind: l.Kind, Username: l.Username, Computer: l.Computer, Device: l.Device, Detail: l.Detail}
	}
	return list, err
}

func read(d *sqlx.DB, where string, n int, args ...any) (list []papers.LogEntry, reasons []string, err error) {
	var rows []struct {
		ID       int64
		At       int64
		Kind     string
		Username string `db:"person_name"`
		Device   string `db:"subject_name"`
		Detail   []byte
	}
	if err := d.Select(&rows, "SELECT id, at, kind, person_name, subject_name, detail FROM remote_events WHERE "+where+" ORDER BY id DESC LIMIT ?", append(args, n)...); err != nil {
		return nil, nil, err
	}
	list = make([]papers.LogEntry, len(rows))
	for i, r := range rows {
		var x detail
		if err := json.Unmarshal(r.Detail, &x); err != nil {
			return nil, nil, err
		}
		list[i] = papers.LogEntry{ID: r.ID, At: r.At, Kind: r.Kind, Username: r.Username, Computer: x.Computer, Device: r.Device, Through: x.Through, Session: x.Session, Detail: x.Words}
		reasons = append(reasons, x.Reason)
	}
	return list, reasons, nil
}

// Seen is the line up to which this person has seen the alerts.
func Seen(d *sqlx.DB, person string) (line int64, err error) {
	err = d.Get(&line, "SELECT COALESCE(MAX(line), 0) FROM remote_alerts_seen WHERE person=?", person)
	return line, err
}

// See notes that. It never goes back, and never beyond what there is: otherwise nobody would see what comes later.
func See(d *sqlx.DB, person string, line int64) error {
	_, err := d.Exec(`INSERT INTO remote_alerts_seen (person, line) SELECT ?, LEAST(?, COALESCE(MAX(id), 0)) FROM remote_events
		ON DUPLICATE KEY UPDATE line=GREATEST(remote_alerts_seen.line, VALUES(line))`, person, line)
	return err
}
