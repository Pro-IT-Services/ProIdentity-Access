//go:build windows

package daemon

import (
	"testing"

	"golang.org/x/sys/windows/registry"
)

// Windows also writes down what it was installed as.
func TestOnServer(t *testing.T) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if kind, _, err := k.GetStringValue("InstallationType"); err != nil || onServer() == (kind == "Client") {
		t.Errorf("onServer is %v on %q (%v)", onServer(), kind, err)
	}
}
