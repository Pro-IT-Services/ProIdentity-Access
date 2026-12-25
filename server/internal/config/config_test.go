package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, dsn, jwt string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "database:\n  dsn: \"" + dsn + "\"\nauth:\n  jwt_secret: \"" + jwt + "\"\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const goodSecret = "b7f3a1c94e2d48a6b0d1f5e8c3a97d21"

func TestLoadRefusesPublishedPlaceholders(t *testing.T) {
	t.Setenv("PROIDENTITY_ALLOW_INSECURE_DEFAULTS", "")
	t.Setenv("PROIDENTITY_JWT_SECRET", "")
	t.Setenv("PROIDENTITY_DATABASE_DSN", "")

	for _, jwt := range []string{
		"change-this-to-a-random-secret-in-production",
		"replace-with-random-secret-at-least-32-characters",
		"set-with-PROIDENTITY_JWT_SECRET",
		"too-short",
	} {
		if _, err := Load(writeConfig(t, "u:strong@tcp(db)/x", jwt)); err == nil {
			t.Errorf("jwt secret %q accepted", jwt)
		}
	}
	for _, dsn := range []string{
		"proidentity:change-this-db-password@tcp(127.0.0.1:3306)/proidentity",
		"proidentity:replace-with-random-db-password@tcp(db:3306)/proidentity",
	} {
		_, err := Load(writeConfig(t, dsn, goodSecret))
		if err == nil {
			t.Errorf("dsn %q accepted", dsn)
		} else if strings.Contains(err.Error(), "@tcp") {
			t.Errorf("the error repeats the DSN: %v", err)
		}
	}
}

func TestLoadAcceptsRealSecrets(t *testing.T) {
	t.Setenv("PROIDENTITY_ALLOW_INSECURE_DEFAULTS", "")
	t.Setenv("PROIDENTITY_JWT_SECRET", "")
	t.Setenv("PROIDENTITY_DATABASE_DSN", "")
	if _, err := Load(writeConfig(t, "u:strong@tcp(db)/x", goodSecret)); err != nil {
		t.Fatal(err)
	}
}

// A placeholder in the file doesn't matter when the environment replaces it,
// which is how the Docker image is configured.
func TestEnvironmentReplacesThePlaceholder(t *testing.T) {
	t.Setenv("PROIDENTITY_ALLOW_INSECURE_DEFAULTS", "")
	t.Setenv("PROIDENTITY_JWT_SECRET", goodSecret)
	t.Setenv("PROIDENTITY_DATABASE_DSN", "u:strong@tcp(db)/x")
	if _, err := Load(writeConfig(t, "proidentity:change-this-db-password@tcp(x)/y", "set-with-PROIDENTITY_JWT_SECRET")); err != nil {
		t.Fatal(err)
	}
}

func TestInsecureDefaultsSwitchStillWorks(t *testing.T) {
	t.Setenv("PROIDENTITY_ALLOW_INSECURE_DEFAULTS", "1")
	t.Setenv("PROIDENTITY_JWT_SECRET", "")
	t.Setenv("PROIDENTITY_DATABASE_DSN", "")
	if _, err := Load(writeConfig(t, "x:change-this-db-password@tcp(x)/y", "short")); err != nil {
		t.Fatal(err)
	}
}

// The storage key lies next to the config file, wherever the server is started
// from, unless another place is set.
func TestStorageKeyFile(t *testing.T) {
	t.Setenv("PROIDENTITY_ALLOW_INSECURE_DEFAULTS", "")
	t.Setenv("PROIDENTITY_JWT_SECRET", "")
	t.Setenv("PROIDENTITY_DATABASE_DSN", "")
	path := writeConfig(t, "u:strong@tcp(db)/x", goodSecret)
	dir := filepath.Dir(path)
	elsewhere := filepath.Join(t.TempDir(), "other.key")

	for _, c := range []struct{ inFile, inEnv, want string }{
		{"", "", filepath.Join(dir, "storage.key")},
		{"keys/db.key", "", filepath.Join(dir, "keys", "db.key")},
		{elsewhere, "", elsewhere},
		{"keys/db.key", elsewhere, elsewhere},
	} {
		body := "database:\n  dsn: \"u:strong@tcp(db)/x\"\n  storage_key_file: '" + c.inFile + "'\nauth:\n  jwt_secret: \"" + goodSecret + "\"\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PROIDENTITY_STORAGE_KEY_FILE", c.inEnv)
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Database.StorageKeyFile != c.want {
			t.Errorf("%+v: %s", c, cfg.Database.StorageKeyFile)
		}
	}

	// A config named without a folder is in the current one.
	t.Chdir(dir)
	t.Setenv("PROIDENTITY_STORAGE_KEY_FILE", "")
	cfg, err := Load("config.yaml")
	if err != nil || !filepath.IsAbs(cfg.Database.StorageKeyFile) {
		t.Errorf("relative config: %v %v", cfg, err)
	}
}
