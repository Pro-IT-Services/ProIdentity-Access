package storagekey

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/jmoiron/sqlx"
)

var errInUse = errors.New("in use")

// found is what a start sees before it does anything.
type found struct {
	file  state // "" when there is no key file
	check fit
	contents
}

// fits reports whether the key opens the check or any value. The check alone
// isn't enough to call a key wrong: "lost" would then give up what still opens.
func (f found) fits() bool { return f.check == fitYes || f.opened > 0 }

type step int

const (
	stepUse     step = iota // all is in place
	stepCheck               // only the check is missing in the database
	stepEncrypt             // encrypt what is still readable
	stepMakeKey             // first start: make the key, then encrypt
)

// Why a start is refused. explain has the words for each.
var (
	errMissing  = errors.New("the storage key is missing")
	errWrong    = errors.New("the storage key doesn't fit this database")
	errOldState = errors.New("the database isn't encrypted, but it should be")
)

// decide says what a start has to do. accept is set by the command with which an
// admin says that the readable values are right. There are three rules:
//
//   - A key is made only while nothing is encrypted yet.
//   - A key is the right one if it opens the check or any value (see fits).
//   - After the changeover, readable values are never taken over by themselves.
func decide(f found, accept bool) (step, error) {
	if f.file == "" {
		if f.check != fitUnknown || len(f.damaged) > 0 {
			return 0, errMissing
		}
		return stepMakeKey, nil
	}
	if !f.fits() && (f.check == fitNo || len(f.damaged) > 0) {
		return 0, errWrong
	}
	switch {
	case accept || f.file == stateReadable:
		return stepEncrypt, nil
	case f.check == fitYes:
		return stepUse, nil
	case !f.fits() && len(f.readable) > 0:
		return 0, errOldState
	}
	return stepCheck, nil // also for a new, empty database
}

// Command is how to run one of the storage-key commands, to copy from the log.
func Command(name string) string {
	program, err := os.Executable()
	if err != nil {
		program = "proidentity"
	}
	return `"` + program + " storage-key " + name + `"`
}

// explain says what is wrong and what to do, for whoever reads the log.
func explain(err error, path string) error {
	switch {
	case errors.Is(err, errMissing):
		return fmt.Errorf(`%w: there is no file %s.
The secrets in this database are encrypted with it. No new key was made, because it couldn't open them.
What to do:
 1. Put your copy of the file there. It has to belong to the user the server runs as, with mode 0600.
 2. If the file is in another place, set database.storage_key_file in config.yaml or PROIDENTITY_STORAGE_KEY_FILE.
 3. Only if every copy is lost: %s explains how to go on without it.`, err, path, Command("lost"))
	case errors.Is(err, errWrong):
		return fmt.Errorf(`%w: %s belongs to another database, or this database to another key.
Nothing was changed. Put the key file and the database from the same server together.
Only if the right key is lost: %s explains how to go on without it.`, err, path, Command("lost"))
	case errors.Is(err, errOldState):
		return fmt.Errorf(`%w: %s says that this server's database is encrypted.
If you restored a backup from before the encryption, run %s once and start the server again.
If you didn't, someone may have changed the database: check it first.`, err, path, Command("encrypt"))
	}
	return err
}

// Start gives the server its storage key. The first start makes the key and
// encrypts the secrets that are readable in the database. When key and database
// don't belong together, it changes nothing and says what to do.
//
// Until Close, the key keeps a connection of db, by which the storage-key commands
// see that the server is running. So db should be a pool that nothing else uses:
// a busy one would delay getting that connection back.
func Start(ctx context.Context, db *sqlx.DB, path string) (*Key, error) {
	path = realPath(path)
	inUse, err := lockFolder(path, false)
	if err != nil {
		return nil, err
	}
	work, err := startWork(ctx, db)
	if err != nil {
		inUse.Close()
		return nil, err
	}
	defer work.close()
	key, err := prepare(ctx, work, path, false)
	if err == nil {
		key.server, err = enter(ctx, db, work)
	}
	if err != nil {
		inUse.Close()
		return nil, explain(err, path)
	}
	key.inUse = inUse
	return key, nil
}

func prepare(ctx context.Context, work *session, path string, accept bool) (*Key, error) {
	file, f, err := examine(ctx, work, path)
	if err != nil {
		return nil, err
	}
	next, err := decide(f, accept)
	if err != nil {
		return nil, err
	}
	if next == stepMakeKey {
		file = &keyFile{key: newKey(), state: stateReadable}
		if err := writeFile(path, *file); err != nil {
			return nil, err
		}
		log.Printf("storage key: made %s. Keep a copy in a safe place, apart from the database backups: without this file, everyone has to set up 2FA and devices again", path)
	}
	tighten(path)
	key := &file.key

	change := func(e sqlx.ExecerContext) error {
		if next != stepUse && f.check != fitYes {
			if err := writeCheck(ctx, e, key); err != nil {
				return err
			}
		}
		if next == stepEncrypt || next == stepMakeKey {
			return encryptAll(ctx, work, path, file)
		}
		return nil
	}
	if next == stepEncrypt && file.state == stateEncrypted {
		if len(f.readable) > 0 {
			log.Printf("storage key: taking over %d readable values, as told: %s", len(f.readable), some(f.readable))
		}
		// What an admin takes over is all or nothing. The key file goes on saying that
		// readable values are refused, so after an interruption no start takes over what
		// someone puts in meanwhile, and none finds the database half done.
		if err := work.transaction(ctx, func(tx *sqlx.Tx) error { return change(tx) }); err != nil {
			return nil, fmt.Errorf("%w. Nothing is left half done: run the command again", err)
		}
	} else if err := change(work); err != nil {
		return nil, fmt.Errorf("%w. Start again to go on", err)
	}
	if next == stepEncrypt || next == stepMakeKey {
		f.readable = nil
	}
	report("aren't encrypted, though this server only writes encrypted ones, so they aren't used. If an older version ran meanwhile, stop the server and run "+Command("encrypt")+"; otherwise someone changed the database", f.readable)
	report("can't be opened with the storage key, so they aren't used", f.damaged)
	return key, nil
}

// examine looks at the key file and at all secrets in the database.
func examine(ctx context.Context, q sqlx.QueryerContext, path string) (*keyFile, found, error) {
	file, err := readFile(path)
	if err != nil {
		return nil, found{}, err
	}
	var f found
	var key *Key
	if file != nil {
		f.file, key = file.state, &file.key
	}
	if f.check, err = readCheck(ctx, q, key); err != nil {
		return nil, found{}, err
	}
	f.contents, err = look(ctx, q, key)
	return file, f, err
}

// encryptAll encrypts what is readable, and then says so in the key file.
func encryptAll(ctx context.Context, work *session, path string, file *keyFile) error {
	total := 0
	for _, c := range columns {
		n, err := c.each(ctx, work, file.key.toSealed(c))
		if err != nil {
			return fmt.Errorf("encrypt the database: %w", err)
		}
		total += n
	}
	n, err := oldConfigKey.each(ctx, work, file.key.takeConfigKey)
	if err != nil {
		return fmt.Errorf("encrypt the database: %w", err)
	}
	total += n
	log.Printf("storage key: encrypted %d values in the database", total)
	if file.state == stateEncrypted {
		return nil
	}
	file.state = stateEncrypted
	return writeFile(path, *file)
}

// report warns about values that aren't used. It names places, never a value.
func report(what string, places []string) {
	if len(places) == 0 {
		return
	}
	log.Printf("WARNING: %d values in the database %s: %s", len(places), what, some(places))
}

// some lists the first places only: there can be thousands.
func some(places []string) string {
	const most = 20
	if len(places) <= most {
		return strings.Join(places, ", ")
	}
	return strings.Join(places[:most], ", ") + fmt.Sprintf(" and %d more", len(places)-most)
}

// realPath follows a symbolic link, so that the file it points to is replaced
// and not the link.
func realPath(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	return path
}

// lockFolder keeps servers and commands apart, see lockDir.
func lockFolder(path string, exclusive bool) (*os.File, error) {
	dir := filepath.Dir(path)
	f, err := lockDir(dir, exclusive)
	switch {
	case errors.Is(err, errInUse) && exclusive:
		return nil, errors.New("the server is running: stop it first")
	case errors.Is(err, errInUse):
		return nil, errors.New("a storage-key command is running: start the server when it is done")
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("the folder %s for the storage key doesn't exist. Create it; in Docker, it must be a volume, or the key is lost with the container", dir)
	case err != nil:
		return nil, fmt.Errorf("the folder of the storage key: %w", err)
	}
	return f, nil
}
