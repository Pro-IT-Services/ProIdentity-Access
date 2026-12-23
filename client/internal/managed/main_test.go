package managed

import (
	"os"
	"runtime"
	"testing"

	"wg-client/internal/secretstore"
)

// The tests must not change the settings and secrets of whoever runs them. On
// Windows the secrets are files in the same folder, so there the real store is
// tested as well.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "proidentity-test")
	if err != nil {
		panic(err)
	}
	for _, name := range []string{"APPDATA", "HOME", "XDG_CONFIG_HOME"} {
		os.Setenv(name, dir)
	}
	if runtime.GOOS != "windows" {
		secretstore.UseMemory()
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
