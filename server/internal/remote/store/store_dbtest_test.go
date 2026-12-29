package store

import (
	"os"
	"testing"

	"github.com/jmoiron/sqlx"

	"proidentity/internal/db"
	"proidentity/remote/papers"
)

func mustAlerts(t *testing.T, d *sqlx.DB, after int64) []papers.Alert {
	t.Helper()
	list, err := Alerts(d, []string{"critical.alone", "access.changed"}, after, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestLog(t *testing.T) {
	dsn := os.Getenv("PROIDENTITY_TEST_DSN")
	if dsn == "" {
		t.Skip("PROIDENTITY_TEST_DSN not set")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for range 2 { // every start of the server does it
		if err := Migrate(d); err != nil {
			t.Fatal(err)
		}
	}
	d.MustExec("DELETE FROM remote_events")
	one := Event{At: 1, Kind: "recording.opened", Person: "u1", Username: "anna", Computer: "PC-ANNA", Agent: "a1", Device: "SRV-ONE", Session: "s1", Detail: `because of "x"`}
	for _, e := range []Event{one, {At: 2, Kind: "recording.deleted", Device: "SRV-TWO"}} {
		if err := Add(d, e); err != nil {
			t.Fatal(err)
		}
	}
	all, err := Events(d, 0, 100)
	if err != nil || len(all) != 2 || all[0].Device != "SRV-TWO" || all[0].Username != "" {
		t.Fatal(all, err)
	}
	if e := all[1]; e.At != 1 || e.Kind != one.Kind || e.Username != "anna" || e.Computer != "PC-ANNA" || e.Device != "SRV-ONE" || e.Session != "s1" || e.Detail != one.Detail {
		t.Error(e)
	}
	if before, err := Events(d, all[0].ID, 100); err != nil || len(before) != 1 || before[0].ID != all[1].ID {
		t.Error(before, err)
	}
	if e := all[0]; len(mustAlerts(t, d, 0)) != 0 {
		t.Error("an ordinary line is an alert:", e)
	}
	secret := Event{At: 3, Kind: "critical.alone", Username: "carla", Computer: "PC-CARLA", Device: "SRV-ONE", Detail: "the terminal", Reason: "my own words"}
	if err := Add(d, secret); err != nil {
		t.Fatal(err)
	}
	alerts := mustAlerts(t, d, 0)
	if len(alerts) != 1 || alerts[0].Username != "carla" || alerts[0].Detail != "the terminal" {
		t.Fatal(alerts)
	}
	if last, err := Events(d, 0, 1); err != nil || last[0].Detail != `the terminal, because: "my own words"` {
		t.Error("the log hasn't got the reason:", last, err)
	}
	if n := len(mustAlerts(t, d, alerts[0].ID)); n != 0 {
		t.Error("still there after this one:", n)
	}
	// Nobody can have seen what isn't there yet, and nothing is unseen again.
	d.MustExec("DELETE FROM remote_alerts_seen")
	for _, x := range [][2]int64{{0, 0}, {alerts[0].ID - 1, alerts[0].ID - 1}, {1 << 60, alerts[0].ID}, {1, alerts[0].ID}} {
		if err := See(d, "u1", x[0]); err != nil {
			t.Fatal(err)
		}
		if line, err := Seen(d, "u1"); err != nil || line != x[1] {
			t.Errorf("seen up to %d: %d, %v", x[0], line, err)
		}
	}
	if line, err := Seen(d, "u2"); err != nil || line != 0 {
		t.Error("somebody else has seen it, too:", line, err)
	}
	d.MustExec("DELETE FROM remote_events WHERE kind='critical.alone'")
	if first, err := Events(d, 0, 1); err != nil || len(first) != 1 || first[0].ID != all[0].ID {
		t.Error(first, err)
	}
}
