package storagekey

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/go-sql-driver/mysql"
	"github.com/jmoiron/sqlx"
)

// batch is how many values one transaction changes. Profiles can have some
// hundred kilobytes each.
var batch = 50

type value struct {
	Row    string `db:"row_id"`
	Stored []byte `db:"stored"`
}

// next reads the values of a column that follow a row, in the order of the rows.
// Empty ones hold no secret and are left out.
func (c Column) next(ctx context.Context, q sqlx.QueryerContext, after, suffix string) ([]value, error) {
	where := ""
	if c.rows != "" {
		where = " AND " + c.rows
	}
	var out []value
	err := sqlx.SelectContext(ctx, q, &out, fmt.Sprintf(
		"SELECT `%[1]s` AS row_id, `%[2]s` AS stored FROM `%[3]s` WHERE `%[1]s` > ? AND LENGTH(`%[2]s`) > 0%[4]s ORDER BY `%[1]s` LIMIT %[5]d%[6]s",
		c.id, c.name, c.table, where, batch, suffix), after)
	var refused *mysql.MySQLError
	if c == ConfigKey && errors.As(err, &refused) && refused.Number == 1146 {
		return nil, nil // no such table yet: "check" looks at a backup from before 028
	}
	if err != nil {
		return nil, fmt.Errorf("read %s.%s: %w", c.table, c.name, err)
	}
	return out, nil
}

func (c Column) store(ctx context.Context, tx sqlx.ExecerContext, row, stored string) error {
	_, err := tx.ExecContext(ctx, fmt.Sprintf("UPDATE `%s` SET `%s`=?%s WHERE `%s`=?", c.table, c.name, c.keep, c.id), []byte(stored), row)
	if err != nil {
		return fmt.Errorf("write %s: %w", c.of(row), err)
	}
	return nil
}

// changeValue changes one value where it is stored, and says whether it did.
type changeValue func(ctx context.Context, tx *sqlx.Tx, row, stored string) (changed bool, err error)

// each goes through the values of a column and changes them, a few per
// transaction if there is none yet. An interruption leaves every value either as it
// was or changed, and the next run does the rest.
func (c Column) each(ctx context.Context, work *session, change changeValue) (changed int, err error) {
	after := ""
	for {
		n, last, err := c.eachOfSome(ctx, work, after, change)
		if err != nil || last == "" {
			return changed, err
		}
		changed, after = changed+n, last
	}
}

func (c Column) eachOfSome(ctx context.Context, work *session, after string, change changeValue) (changed int, last string, err error) {
	err = work.transaction(ctx, func(tx *sqlx.Tx) error {
		values, err := c.next(ctx, tx, after, " FOR UPDATE")
		if err != nil {
			return err
		}
		for _, v := range values {
			last = v.Row
			done, err := change(ctx, tx, v.Row, string(v.Stored))
			if err != nil {
				return err
			}
			if done {
				changed++
			}
		}
		return nil
	})
	return changed, last, err
}

// toSealed encrypts the readable values of a column.
func (k *Key) toSealed(c Column) changeValue {
	return func(ctx context.Context, tx *sqlx.Tx, row, stored string) (bool, error) {
		if sealed(stored) {
			return false, nil
		}
		out, err := k.sealWhole(c, row, stored)
		if err != nil {
			return false, err
		}
		return true, c.store(ctx, tx, row, out)
	}
}

// sealWhole encrypts a value of which the readable one is about to go, and opens
// it again first.
func (k *Key) sealWhole(c Column, row, plain string) (string, error) {
	out, err := k.Seal(c, row, []byte(plain))
	if err != nil {
		return "", err
	}
	if back, err := k.Open(c, row, out); err != nil || string(back) != plain {
		return "", fmt.Errorf("%s couldn't be encrypted correctly", c.of(row))
	}
	return out, nil
}

// toReadable decrypts the encrypted values of a column. What doesn't open stays:
// nothing could be put in its place.
func (k *Key) toReadable(c Column) changeValue {
	return func(ctx context.Context, tx *sqlx.Tx, row, stored string) (bool, error) {
		if !sealed(stored) {
			return false, nil
		}
		plain, err := k.Open(c, row, stored)
		if errors.Is(err, ErrDamaged) || err == nil && len(plain) == 0 {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if c == ConfigKey { // older versions look for it elsewhere
			return true, returnConfigKey(ctx, tx, row, string(plain))
		}
		return true, c.store(ctx, tx, row, string(plain))
	}
}

// contents is what stands in the columns for secrets.
type contents struct {
	opened   int      // encrypted, and the key opens them
	readable []string // not encrypted: where
	damaged  []string // encrypted, but not to be opened with the key: where
}

// look goes through all secrets. key is nil when there is none; then every
// encrypted value counts as damaged.
func look(ctx context.Context, q sqlx.QueryerContext, key *Key) (contents, error) {
	var out contents
	for _, c := range append(columns[:len(columns):len(columns)], oldConfigKey) {
		for after := ""; ; {
			values, err := c.next(ctx, q, after, "")
			if err != nil {
				return contents{}, err
			}
			if len(values) == 0 {
				break
			}
			for _, v := range values {
				after = v.Row
				if !sealed(string(v.Stored)) {
					out.readable = append(out.readable, c.of(v.Row))
				} else if key == nil {
					out.damaged = append(out.damaged, c.of(v.Row))
				} else if _, err := key.Open(c, v.Row, string(v.Stored)); err != nil {
					out.damaged = append(out.damaged, c.of(v.Row))
				} else {
					out.opened++
				}
			}
		}
	}
	return out, nil
}

// fit is what the check in the database says about the key.
type fit int

const (
	fitUnknown fit = iota // no check: the database was never encrypted
	fitYes
	fitNo
)

// storedCheck is the check as it is in the database, "" when there is none.
func storedCheck(ctx context.Context, q sqlx.QueryerContext) (string, error) {
	var stored string
	err := sqlx.GetContext(ctx, q, &stored, "SELECT `value` FROM settings WHERE `key`=?", checkRow)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("read settings: %w", err)
	}
	return stored, nil
}

func readCheck(ctx context.Context, q sqlx.QueryerContext, key *Key) (fit, error) {
	stored, err := storedCheck(ctx, q)
	if err != nil || stored == "" {
		return fitUnknown, err
	}
	if key != nil {
		if text, err := key.Open(checkColumn, checkRow, stored); err == nil && string(text) == checkText {
			return fitYes, nil
		}
	}
	return fitNo, nil
}

func writeCheck(ctx context.Context, e sqlx.ExecerContext, key *Key) error {
	stored, err := key.Seal(checkColumn, checkRow, []byte(checkText))
	if err != nil {
		return err
	}
	if _, err := e.ExecContext(ctx, "INSERT INTO settings (`key`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value`=VALUES(`value`)", checkRow, stored); err != nil {
		return fmt.Errorf("write settings: %w", err)
	}
	return nil
}
