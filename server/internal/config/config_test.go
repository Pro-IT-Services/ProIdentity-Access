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
