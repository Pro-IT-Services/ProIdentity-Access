package daemon

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"wg-client/internal/update"
	"wg-client/relsig"
)

// ShowVersion writes which version this is and which keys count for its updates.
// People compare the short codes with those they have on paper. dir is the folder of
// the updates, which only administrators can read.
func ShowVersion(out io.Writer, dir string) { showVersion(out, dir, relsig.Builtin()) }

func showVersion(out io.Writer, dir string, keys *relsig.Keys) {
	kept, err := os.ReadFile(filepath.Join(dir, listFile))
	if err == nil {
		err = keys.Restore(string(kept))
	}
	code := func(p relsig.Public) string {
		if c := relsig.ShortCode(p.ID()); c != "" {
			return c
		}
		return "none, this program accepts no update"
	}
	date := "none, not a release"
	if d, err := time.Parse(time.RFC3339, update.BuildDate); err == nil {
		date = d.UTC().Format(time.DateOnly)
	}
	release, number := keys.Current()
	fmt.Fprintf(out, "Version: %s\nDate: %s\nRelease key: %s\nOffline key: %s\nKey list: %d\n",
		update.Version, date, code(release), code(keys.Offline), number)
	switch {
	case keys.Damaged():
		fmt.Fprintln(out, "This list is damaged. The key counts only after the server has sent the list again.")
	case errors.Is(err, fs.ErrPermission):
		fmt.Fprintln(out, "Start this as an administrator to see whether this computer has a newer list.")
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		fmt.Fprintf(out, "The kept list of keys doesn't count: %v.\n", err)
	}
}
