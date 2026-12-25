package secretstore

import (
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestNames(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	if runtime.GOOS != "windows" {
		UseMemory()
	}
	stored := func() string {
		names, err := Names()
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(names)
		return strings.Join(names, " ")
	}
	if got := stored(); got != "" {
		t.Errorf("before anything is stored: %s", got)
	}
	for _, name := range []string{ManagedToken, "openvpn-pw-1"} {
		if err := Put(name, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if got := stored(); got != "managed-token openvpn-pw-1" {
		t.Errorf("stored: %s", got)
	}
	if err := Delete("openvpn-pw-1"); err != nil || stored() != "managed-token" {
		t.Errorf("after deleting one: %s (%v)", stored(), err)
	}
}

// The list of profiles is read again and again, also while the person signs out.
func TestDeleteWhileReading(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	if runtime.GOOS != "windows" {
		UseMemory()
	}
	for range 200 {
		if err := Put("openvpn-pw-1", []byte("x")); err != nil {
			t.Fatal(err)
		}
		var readers sync.WaitGroup
		for range 4 {
			readers.Go(func() {
				for range 5 {
					_, _ = Get("openvpn-pw-1")
				}
			})
		}
		if err := Delete("openvpn-pw-1"); err != nil {
			t.Fatal(err)
		}
		readers.Wait()
	}
}
