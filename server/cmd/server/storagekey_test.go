package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestStorageKeyCommandLine(t *testing.T) {
	for _, args := range [][]string{{}, {"destroy"}, {"check", "a.yaml", "b.yaml"}, {"decrypt", lostConfirmation}} {
		var out, problems strings.Builder
		if code := storageKeyCommand(args, &out, &problems); code != 2 || !strings.HasPrefix(problems.String(), "Usage:") {
			t.Errorf("%q = %d %s", args, code, problems.String())
		}
	}
	// Without the confirmation it only says what would happen and where it looks for
	// the key, and doesn't need the database.
	noService(t)
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfg, []byte("database:\n  storage_key_file: other.key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, problems strings.Builder
	code := storageKeyCommand([]string{"lost", cfg}, &out, &problems)
	for _, says := range []string{"2FA is turned off for everyone", "storage-key lost " + lostConfirmation,
		"looks for the key at " + filepath.Join(filepath.Dir(cfg), "other.key") + ".", "also looks at " + filepath.Join(filepath.Dir(cfg), "storage.key") + "."} {
		if code != 0 || !strings.Contains(out.String(), says) {
			t.Errorf("lost = %d without %q: %s%s", code, says, out.String(), problems.String())
		}
	}
}

// noService is a machine without systemd and without variables for the server.
func noService(t *testing.T) {
	t.Helper()
	serviceIs(t, "")
	for _, name := range []string{"PROIDENTITY_DATABASE_DSN", "PROIDENTITY_JWT_SECRET", "PROIDENTITY_STORAGE_KEY_FILE", "PROIDENTITY_SERVICE_NAME"} {
		t.Setenv(name, "") // put back after the test
		os.Unsetenv(name)
	}
}

// serviceIs sets what "systemctl show" says about the service.
func serviceIs(t *testing.T, shown string) {
	old := systemctl
	t.Cleanup(func() { systemctl = old })
	systemctl = func(args ...string) (string, error) {
		if len(args) < 2 || args[1] != "proidentity.service" {
			return "Environment=\nWorkingDirectory=\n", nil // a unit that doesn't exist
		}
		return shown, nil
	}
}

func TestDefaultConfig(t *testing.T) {
	installed := filepath.Join(t.TempDir(), "config.yaml")
	if got := defaultConfig(installed); got != "config.yaml" {
		t.Errorf("not installed: %s", got)
	}
	if err := os.WriteFile(installed, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := defaultConfig(installed); got != installed {
		t.Errorf("installed: %s", got)
	}
}

func TestEnvironmentFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proidentity.env")
	if v, err := readEnvFile(path); err != nil || len(v) != 0 {
		t.Errorf("no file: %v %v", v, err)
	}
	text := "# comment\n; comment\n\nPROIDENTITY_TEST_A=u:p=w@tcp(127.0.0.1:3306)/db\r\nPROIDENTITY_TEST_B=\"a b\"\nPROIDENTITY_TEST_SET=file\nPI_TEST_OTHER=x\nno assignment\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PROIDENTITY_TEST_SET", "shell")
	for _, name := range []string{"PROIDENTITY_TEST_A", "PROIDENTITY_TEST_B", "PI_TEST_OTHER"} {
		t.Setenv(name, "") // put back after the test
		os.Unsetenv(name)
	}
	v, err := readEnvFile(path)
	if err == nil {
		err = v.use()
	}
	if err != nil {
		t.Fatal(err)
	}
	// What isn't for the server, like a PATH, stays as it is.
	for name, want := range map[string]string{"PROIDENTITY_TEST_A": "u:p=w@tcp(127.0.0.1:3306)/db", "PROIDENTITY_TEST_B": "a b", "PROIDENTITY_TEST_SET": "shell", "PI_TEST_OTHER": ""} {
		if got := os.Getenv(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

// The commands find database and key where the service does: the shell, then the
// environment files of its unit, then the unit, then the config file.
func TestTheCommandsFindTheSettingsOfTheService(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	write := func(name, text string) string {
		t.Helper()
		if err := os.WriteFile(path(name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path(name)
	}
	cfg := write("config.yaml", "database:\n  dsn: from-config\n  storage_key_file: config.key\n")
	other := write("other.yaml", "database: {}\n")
	first := write("first.env", "PROIDENTITY_STORAGE_KEY_FILE=first.key\n")
	second := write("second.env", "PROIDENTITY_STORAGE_KEY_FILE=second.key\n")
	starts := func(args string) string {
		return "ExecStart={ path=/opt/proidentity/bin/proidentity ; argv[]=/opt/proidentity/bin/proidentity" + args + " ; ignore_errors=no ; start_time=[n/a] ; pid=0 }\n"
	}
	// As systemctl shows it: quotes around what has special characters.
	inUnit := `Environment=LANG=C "PROIDENTITY_DATABASE_DSN=u:a\"b\$c\\ d@tcp(db)/x" PROIDENTITY_STORAGE_KEY_FILE=unit.key` + "\n"
	const dsn = `u:a"b$c\ d@tcp(db)/x`
	files := "EnvironmentFiles=" + first + " (ignore_errors=yes)\nEnvironmentFiles=" + second + " (ignore_errors=no)\nEnvironmentFiles=" + path("missing.env") + " (ignore_errors=yes)\n"

	for _, c := range []struct {
		name, unit, beside, shell string
		dsn, key                  string
		others                    []string
	}{
		{name: "nothing but the config", dsn: "from-config", key: "config.key", others: []string{"storage.key"}},
		{name: "environment file without a unit", beside: "beside.key", dsn: "from-config", key: "beside.key", others: []string{"config.key", "storage.key"}},
		{name: "in the unit", unit: inUnit + starts(" "+cfg), dsn: dsn, key: "unit.key", others: []string{"config.key", "storage.key"}},
		{name: "in files of the unit", unit: files + inUnit + starts(" "+cfg), dsn: dsn, key: "second.key", others: []string{"config.key", "storage.key", "first.key", "unit.key"}},
		{name: "in the shell", unit: inUnit + starts(" "+cfg), shell: "shell.key", dsn: dsn, key: "shell.key", others: []string{"config.key", "storage.key", "unit.key"}},
		{name: "a file that the unit doesn't read", unit: starts(" " + cfg), beside: "beside.key", dsn: "from-config", key: "config.key", others: []string{"storage.key", "beside.key"}},
		{name: "relative config", unit: inUnit + "WorkingDirectory=" + dir + "\n" + starts(""), dsn: dsn, key: "unit.key", others: []string{"config.key", "storage.key"}},
		// A command for this config must never end up at the database of another one.
		{name: "unit of another server", unit: inUnit + starts(" "+other), dsn: "from-config", key: "config.key", others: []string{"storage.key", "unit.key"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			noService(t)
			serviceIs(t, c.unit)
			if c.beside != "" {
				write("proidentity.env", "PROIDENTITY_STORAGE_KEY_FILE="+c.beside+"\n")
				defer os.Remove(path("proidentity.env"))
			}
			if c.shell != "" {
				t.Setenv("PROIDENTITY_STORAGE_KEY_FILE", c.shell)
			}
			got, others, err := databaseSettings(cfg)
			if err != nil {
				t.Fatal(err)
			}
			for i, name := range c.others {
				c.others[i] = path(name)
			}
			if got.DSN != c.dsn || got.StorageKeyFile != path(c.key) || !slices.Equal(others, c.others) {
				t.Errorf("database %q, key %s, also named %v", got.DSN, got.StorageKeyFile, others)
			}
		})
	}

	// Not to know the settings is no reason to go on with other ones.
	noService(t)
	systemctl = func(...string) (string, error) { return "", errors.New("exit status 1") }
	if _, _, err := databaseSettings(cfg); err == nil {
		t.Error("went on without the settings of the service")
	}
}
