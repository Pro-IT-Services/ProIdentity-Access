package api

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/jmoiron/sqlx"

	"proidentity/internal/pushauth"
	"proidentity/internal/remote/phones/standin"
	"proidentity/internal/storagekey"
)

// settingsOnly is a database with nothing but settings. The next question for lost fails, as when the connection breaks.
type settingsOnly struct {
	driver.Conn
	values map[string]string
	lost   string
}

func (d *settingsOnly) Connect(context.Context) (driver.Conn, error) { return d, nil }
func (d *settingsOnly) Driver() driver.Driver                        { return nil }
func (d *settingsOnly) Close() error                                 { return nil }

func (d *settingsOnly) QueryContext(_ context.Context, _ string, args []driver.NamedValue) (driver.Rows, error) {
	name := args[0].Value.(string)
	if name == d.lost {
		d.lost = ""
		return nil, errors.New("invalid connection")
	}
	return &oneSetting{d.values[name]}, nil
}

func (d *settingsOnly) ExecContext(_ context.Context, _ string, args []driver.NamedValue) (driver.Result, error) {
	d.values[args[0].Value.(string)] = args[1].Value.(string)
	return driver.RowsAffected(1), nil
}

type oneSetting struct{ value string }

func (r *oneSetting) Columns() []string { return []string{"value"} }
func (r *oneSetting) Close() error      { return nil }
func (r *oneSetting) Next(row []driver.Value) error {
	if r.value == "" {
		return io.EOF
	}
	row[0], r.value = r.value, ""
	return nil
}

// A database that fails for a moment says nothing about the protection of the API key. A check at this moment must not
// begin anew: the pair for signed requests would be gone, or the API key would go without the second encryption.
func TestAFailingDatabaseTakesNoProtection(t *testing.T) {
	for _, blocked := range []bool{false, true} { // by somebody in between who wants the API key
		pi, d, key := standin.New(t), &settingsOnly{values: map[string]string{}}, storagekey.ForTests()
		s := &Server{db: sqlx.NewDb(sql.OpenDB(d), "mysql"), key: key, cloud: pi.Cloud()}
		stored, err := key.Seal(storagekey.Setting, storagekey.PushAPIKey, []byte(pi.Key))
		if err != nil {
			t.Fatal(err)
		}
		d.values[storagekey.PushAPIKey] = stored
		pair := pushauth.NewSigner()
		pair.ID = "id-1"
		pi.Signers = map[string]string{pair.ID: pair.Public()}
		if err := (pushauth.Account{APIKey: pi.Key, Protection: pushauth.Protection{Sealed: true, Signer: pair}}).Save(s.db, key); err != nil {
			t.Fatal(err)
		}
		before := s.pushAccount()
		if !before.Sealed || before.Signer != pair {
			t.Fatalf("%+v", before)
		}
		if blocked {
			pi.Before = func(w http.ResponseWriter, r *http.Request) bool {
				if strings.HasPrefix(r.URL.Path, "/api/v2") {
					w.WriteHeader(http.StatusBadGateway)
					return true
				}
				return false
			}
		}
		d.lost = storagekey.PushProtection
		if _, _, err := s.checkProIdentity(t.Context(), ""); err == nil || errors.Is(err, pushauth.ErrProtection) || d.lost != "" {
			t.Errorf("blocked %t: a check without the database: %v", blocked, err)
		}
		if a := s.pushAccount(); a != before || len(pi.Plain) > 0 {
			t.Errorf("blocked %t: sealed %t, the pair is kept %t, without encryption %v", blocked, a.Sealed, a.Signer == pair, pi.Plain)
		}
		if blocked {
			continue
		}
		// What stands there and can't be used does begin anew.
		noJSON, _ := key.Seal(storagekey.Setting, storagekey.PushProtection, []byte("{"))
		for _, broken := range []string{"broken", stored, noJSON} {
			d.values[storagekey.PushProtection] = broken
			if _, _, err := s.checkProIdentity(t.Context(), ""); err != nil || !s.pushAccount().Sealed {
				t.Errorf("a damaged value: %v", err)
			}
		}
	}
}
