package storagekey

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jmoiron/sqlx"
)

// Check says whether the key file fits the database, and changes nothing. It also
// works while the server is running.
func Check(ctx context.Context, db *sqlx.DB, path string, out io.Writer) error {
	path = realPath(path)
	file, f, err := examine(ctx, db, path)
	if err != nil {
		return err
	}
	if file == nil && f.check == fitUnknown && len(f.damaged) == 0 {
		fmt.Fprintf(out, "There is no storage key yet, and nothing in the database is encrypted. The next start of the server makes %s.\n", path)
		return nil
	}
	if _, err := decide(f, false); err != nil {
		return explain(err, path)
	}
	if file.state == stateReadable {
		fmt.Fprintf(out, "The key %s fits. %d values are encrypted and %d are readable: the next start of the server encrypts those.\n", path, f.opened, len(f.readable))
		return nil
	}
	fmt.Fprintf(out, "The key %s fits this database: all %d encrypted values that belong to it can be opened.\n", path, f.opened)
	if len(f.readable) > 0 {
		fmt.Fprintf(out, "Not encrypted, so the server refuses them (%d): %s\n", len(f.readable), some(f.readable))
	}
	if len(f.damaged) > 0 {
		fmt.Fprintf(out, "Can't be opened with this key (%d): %s\n", len(f.damaged), some(f.damaged))
	}
	if len(f.readable)+len(f.damaged) > 0 {
		return errors.New("some values can't be used")
	}
	return nil
}

// Fits says whether a key file belongs to the database of a backup, before anything is restored: stored is the value of its row
// storage_key_check. It needs no database.
func Fits(file io.Reader, stored string) error {
	text, err := io.ReadAll(io.LimitReader(file, 64<<10))
	if err != nil {
		return fmt.Errorf("the storage key can't be read: %w", err)
	}
	f, err := parseFile(text)
	if err != nil {
		return err
	}
	if plain, err := f.key.Open(checkColumn, checkRow, stored); err != nil || string(plain) != checkText {
		return errWrong
	}
	return nil
}

// alone makes sure that no server runs with this key or this database, and that
// none starts until done is called.
func alone(ctx context.Context, db *sqlx.DB, path string, out io.Writer) (work *session, done func(), err error) {
	inUse, err := lockFolder(path, true)
	if err != nil {
		return nil, nil, err
	}
	if work, err = startCommand(ctx, db, out); err != nil {
		inUse.Close()
		return nil, nil, err
	}
	return work, func() { work.close(); inUse.Close() }, nil
}

// Encrypt takes over the readable values in the database, also after the
// changeover: for a backup from before it, or when an older version ran meanwhile.
func Encrypt(ctx context.Context, db *sqlx.DB, path string, out io.Writer) error {
	path = realPath(path)
	work, done, err := alone(ctx, db, path, out)
	if err != nil {
		return err
	}
	defer done()
	if _, err := prepare(ctx, work, path, true); err != nil {
		return explain(err, path)
	}
	fmt.Fprintln(out, "The secrets in the database are encrypted. You can start the server.")
	return nil
}

// Decrypt makes all secrets in the database readable again, for a version of the
// server that doesn't know the storage key. The key file stays: the next start
// of a version that knows it encrypts everything with it again.
func Decrypt(ctx context.Context, db *sqlx.DB, path string, out io.Writer) error {
	path = realPath(path)
	work, done, err := alone(ctx, db, path, out)
	if err != nil {
		return err
	}
	defer done()

	file, f, err := examine(ctx, work, path)
	if err != nil {
		return err
	}
	next, err := decide(f, false)
	if err != nil {
		return explain(err, path)
	}
	if next == stepMakeKey {
		fmt.Fprintln(out, "Nothing in this database is encrypted.")
		return nil
	}
	// An older version would use whatever is readable, so nothing foreign may be
	// among it.
	if file.state == stateEncrypted && len(f.readable) > 0 {
		return fmt.Errorf(`nothing was changed: %d values are readable already, though this server only writes encrypted ones: %s.
If they are right, for example because an older version ran meanwhile, run %s first. Otherwise remove them`, len(f.readable), some(f.readable), Command("encrypt"))
	}
	// First of all, so that after an interruption a start encrypts the rest again,
	// and this command can go on where it was.
	if file.state != stateReadable {
		file.state = stateReadable
		if err := writeFile(path, *file); err != nil {
			return err
		}
	}
	// A new check tells a server that was cut off from the database what happened.
	if err := writeCheck(ctx, work, &file.key); err != nil {
		return err
	}
	total := 0
	for _, c := range columns {
		n, err := c.each(ctx, work, file.key.toReadable(c))
		if err != nil {
			return fmt.Errorf("decrypt the database: %w. Run the command again to go on", err)
		}
		total += n
	}
	if len(f.damaged) > 0 {
		// The check stays: with it, the next start knows that the key is the right one.
		fmt.Fprintf(out, "%d values are readable again. Not these, which the key doesn't open (%d): %s\n", total, len(f.damaged), some(f.damaged))
		return errors.New("some values couldn't be decrypted")
	}
	if _, err := work.ExecContext(ctx, "DELETE FROM settings WHERE `key`=?", checkRow); err != nil {
		return fmt.Errorf("write settings: %w", err)
	}
	fmt.Fprintf(out, "%d values are readable again. Now install the older version before you start the server: this version would encrypt them again.\nKeep %s for the next update.\n", total, path)
	return nil
}

// LostWarning is what losing the key costs.
const LostWarning = `Without the storage key, nobody can read the secrets in the database any more. To go on without it:
 - 2FA is turned off for everyone, and each person sets it up again. Until then their password alone signs them in.
 - Everyone is signed out, and each device registers again by itself at the next sign-in.
 - Profiles that people stored themselves are deleted. They import them again.
 - Assigned OpenVPN and WireGuard profiles stay in the list, but their files have to be uploaded again.
 - The ProIdentity API key has to be entered again.
 - WireGuard servers get new keys. People just connect again.
Users, passwords, passkeys, roles, resources and logs stay.
`

// Lost removes what only the lost key could open, so that the server starts
// with a new one. others are paths of a key file that the settings name somewhere
// else, though the server doesn't use them. newPair makes a WireGuard key pair.
func Lost(ctx context.Context, db *sqlx.DB, path string, others []string, newPair func() (private, public string, err error), out io.Writer) error {
	path = realPath(path)
	work, done, err := alone(ctx, db, path, out)
	if err != nil {
		return err
	}
	defer done()

	// An error here, also about a damaged file, ends it: that is no proof that the
	// key is lost.
	file, f, err := examine(ctx, work, path)
	if err != nil {
		return err
	}
	if _, err := decide(f, false); !errors.Is(err, errMissing) && !errors.Is(err, errWrong) {
		return fmt.Errorf("nothing was changed: the key isn't lost. Looked at %s. %s says more", path, Command("check"))
	}
	looked := []string{path}
	for _, other := range others {
		if other = realPath(other); slices.Contains(looked, other) {
			continue
		}
		looked = append(looked, other)
		if file, f, err := examine(ctx, work, other); err != nil {
			return fmt.Errorf("nothing was changed: %w", err)
		} else if file != nil && f.fits() {
			return fmt.Errorf(`nothing was changed: the key isn't lost. %s fits this database, and one of the settings names it.
The server looks at %s. Put the file there, or set database.storage_key_file in config.yaml or PROIDENTITY_STORAGE_KEY_FILE to where it is`, other, path)
		}
	}
	fmt.Fprintf(out, "No key that fits this database is in %s.\n", strings.Join(looked, " or "))

	if err := forget(ctx, work, newPair); err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	if file != nil {
		aside := path + ".unused-" + time.Now().UTC().Format("20060102150405")
		if err := os.Rename(path, aside); err != nil {
			return fmt.Errorf("the database is ready, but %s is in the way: %w. Move it to another folder before you start the server", path, err)
		}
		fmt.Fprintf(out, "The key file that didn't fit is now %s.\n", aside)
	}
	fmt.Fprintln(out, "Done. The next start of the server makes a new storage key: keep a copy of it, apart from the database backups.")
	return nil
}

// forget removes every encrypted value in one transaction. Whoever has 2FA in the
// ProIdentity app loses it too: without the API key nobody could check their code,
// and an admin couldn't sign in to enter it.
func forget(ctx context.Context, work *session, newPair func() (private, public string, err error)) error {
	tx, err := work.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := forgetConfigKeys(ctx, tx); err != nil { // before the devices are gone
		return err
	}
	for _, statement := range []string{
		// In this order: MariaDB uses the new value of a column in what follows it.
		`UPDATE users SET setup_complete=IF(totp_enabled=1, 0, setup_complete), totp_enabled=0, totp_method='local',
			totp_secret=NULL, totp_pending_secret=NULL, token_version=token_version+1`,
		"DELETE FROM installations",
		"UPDATE openvpn_profiles SET config_encrypted=''",
		"UPDATE wireguard_profiles SET config_encrypted=''",
		"DELETE FROM settings WHERE " + Setting.rows,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM settings WHERE `key`=?", checkRow); err != nil {
		return err
	}
	var servers []string
	if err := tx.SelectContext(ctx, &servers, "SELECT id FROM wg_servers WHERE private_key<>'' FOR UPDATE"); err != nil {
		return err
	}
	for _, id := range servers {
		private, public, err := newPair()
		if err != nil {
			return err
		}
		// Readable for now: the next start encrypts it.
		if _, err := tx.ExecContext(ctx, "UPDATE wg_servers SET private_key=?, public_key=? WHERE id=?", private, public, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
