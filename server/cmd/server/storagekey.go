package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/jmoiron/sqlx"
	"proidentity/internal/config"
	"proidentity/internal/db"
	"proidentity/internal/storagekey"
	"proidentity/internal/wireguard"
)

const storageKeyUsage = `Usage: proidentity storage-key COMMAND [config.yaml]

The storage key encrypts the secrets in the database. See "Storage Key" in the README.

  check    says whether the key file fits the database
  decrypt  makes the secrets in the database readable again, before you go back
           to a version that doesn't know the storage key
  encrypt  encrypts readable secrets, after you restored a backup from before
           the encryption or an older version ran meanwhile
  lost     goes on without a lost key: everyone sets up 2FA and devices again

Stop the server first for all but "check". Without config.yaml, the one in
/etc/proidentity is used, or else the one in the current folder. The settings of
the service count too: proidentity.env next to config.yaml, and its systemd unit.
If the unit isn't called "proidentity", set PROIDENTITY_SERVICE_NAME.
`

const lostConfirmation = "--delete-secrets"

// storageKeyCommand runs "proidentity storage-key ..." and returns its exit code.
func storageKeyCommand(args []string, out, problems io.Writer) int {
	if len(args) == 2 && args[0] == "fits" { // for restore of install-release.sh: the key comes on stdin
		if err := storagekey.Fits(os.Stdin, args[1]); err != nil {
			fmt.Fprintf(problems, "ERROR: %v\n", err)
			return 1
		}
		return 0
	}
	confirmed := false
	var rest []string
	for _, a := range args {
		if a == lostConfirmation {
			confirmed = true
		} else {
			rest = append(rest, a)
		}
	}
	if len(rest) == 0 || len(rest) > 2 || confirmed && rest[0] != "lost" {
		fmt.Fprint(problems, storageKeyUsage)
		return 2
	}
	cfgPath := defaultConfig("/etc/proidentity/config.yaml")
	if len(rest) == 2 {
		cfgPath = rest[1]
	}
	if err := runStorageKey(rest[0], cfgPath, confirmed, out); err != nil {
		if errors.Is(err, errUsage) {
			fmt.Fprint(problems, storageKeyUsage)
			return 2
		}
		fmt.Fprintf(problems, "ERROR: %v\n", err)
		return 1
	}
	return 0
}

var errUsage = errors.New("unknown command")

func runStorageKey(command, cfgPath string, confirmed bool, out io.Writer) error {
	var otherKeyFiles []string
	commands := map[string]func(ctx context.Context, d *sqlx.DB, path string, out io.Writer) error{
		"check":   storagekey.Check,
		"encrypt": storagekey.Encrypt,
		"decrypt": storagekey.Decrypt,
		"lost": func(ctx context.Context, d *sqlx.DB, path string, out io.Writer) error {
			return storagekey.Lost(ctx, d, path, otherKeyFiles, wireguard.GenerateKeypair, out)
		},
	}
	run, ok := commands[command]
	if !ok {
		return errUsage
	}
	cfg, otherKeyFiles, err := databaseSettings(cfgPath)
	if err != nil {
		return err
	}
	if command == "lost" && !confirmed {
		fmt.Fprint(out, storagekey.LostWarning, "This can't be undone. First look for a copy of the key file, and make a backup of the database.\n")
		fmt.Fprintf(out, "The server looks for the key at %s.\n", cfg.StorageKeyFile)
		if len(otherKeyFiles) > 0 {
			fmt.Fprintf(out, "This command also looks at %s.\n", strings.Join(otherKeyFiles, " and "))
		}
		fmt.Fprint(out, "To do it: ", storagekey.Command("lost "+lostConfirmation), "\n")
		return nil
	}
	// A restored backup may lack the room for encrypted values. And what an encrypted
	// database left behind beside it would make its readable secrets look lost.
	if command == "encrypt" || command == "lost" {
		if err := migrate(cfg.DSN); err != nil {
			return err
		}
	}
	d, err := db.Open(cfg.DSN)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer d.Close()
	return run(context.Background(), d, cfg.StorageKeyFile, out)
}

// databaseSettings finds the database and the storage key the way the service does.
// otherKeyFiles are all other paths that any place names for the key.
func databaseSettings(cfgPath string) (cfg config.DatabaseConfig, otherKeyFiles []string, err error) {
	used, others, err := serviceVariables(cfgPath)
	if err != nil {
		return cfg, nil, err
	}
	for _, v := range used {
		if err := v.use(); err != nil {
			return cfg, nil, err
		}
	}
	cfg, named, err := config.LoadDatabase(cfgPath)
	if err != nil {
		return cfg, nil, err
	}
	for _, v := range append(used, others...) {
		if file := v["PROIDENTITY_STORAGE_KEY_FILE"]; file != "" {
			if file, err = config.StorageKeyFile(cfgPath, file); err != nil {
				return cfg, nil, err
			}
			named = append(named, file)
		}
	}
	for _, file := range named {
		if file != cfg.StorageKeyFile && !slices.Contains(otherKeyFiles, file) {
			otherKeyFiles = append(otherKeyFiles, file)
		}
	}
	return cfg, otherKeyFiles, nil
}

func defaultConfig(installed string) string {
	if _, err := os.Stat(installed); err == nil {
		return installed
	}
	return "config.yaml"
}

// envLine splits NAME=value, with the quotes around the value removed.
func envLine(line string) (name, value string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' || line[0] == ';' {
		return "", "", false
	}
	name, value, ok = strings.Cut(line, "=")
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	if n := len(value); n >= 2 && value[0] == value[n-1] && (value[0] == '"' || value[0] == '\'') {
		value = value[1 : n-1]
	}
	return name, value, ok && name != ""
}
