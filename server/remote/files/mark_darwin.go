package files

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"proidentity/remote/text"
)

// On a Mac a program is a folder, which has the mark, too.
const marksFolders = true

// spelled is a name as every other system writes it. Finder writes some letters in two parts, and finds a file under
// both spellings.
func spelled(name string) string { return text.NFC(name) }

// setMark says "from the internet", like a browser does, and names neither server nor device. macOS then asks before
// it opens a program or script for the first time. The mark is made through the open file, so it can't land beside
// it, and in the form that Apple's own interface writes, which takes only a path. 0081: downloaded, not yet allowed.
func setMark(f *os.File) error {
	err := unix.Fsetxattr(int(f.Fd()), "com.apple.quarantine", fmt.Appendf(nil, "0081;%08x;ProIdentity Access;", time.Now().Unix()), 0)
	if err != nil {
		return errors.Join(&Stop{WhyNoMark, ""}, err)
	}
	return nil
}
