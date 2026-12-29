package files

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"proidentity/remote/papers"
)

// Another program has one of the files for itself: the person hears which one it is, also in a folder.
func TestOpenElsewhere(t *testing.T) {
	here, d := t.TempDir(), &device{folder: t.TempDir()}
	write(t, here, "alone.txt", []byte("a"))
	write(t, here, "folder/a.txt", []byte("a"))
	write(t, here, "folder/ledger.xlsx", []byte("b"))
	x := connect(t, d, 0, both...)
	for name, file := range map[string]string{"alone.txt": "alone.txt", "folder": "folder/ledger.xlsx"} {
		p, _ := windows.UTF16PtrFromString(filepath.Join(here, filepath.FromSlash(file)))
		h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		from, err := Choose([]string{filepath.Join(here, name)})
		if err != nil {
			t.Fatal(err)
		}
		_, err = x.app.Put(t.Context(), Copy{Key: papers.NewID()}, Put{Where: "/"}, from)
		if s, ok := errors.AsType[*Stop](err); !ok || s.Why != WhyInUse || s.Detail != file {
			t.Error(name, err)
		}
		from.Close()
		windows.CloseHandle(h)
	}
	for range 100 { // the other side hears of it a moment later
		if len(tree(t, d.folder)) == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error(tree(t, d.folder))
}
