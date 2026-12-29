package browse

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"proidentity/remote/screen/tiles"
)

// TestMain: the test itself is the window's process, too. The window stands outside the screen and never gets the
// keyboard.
func TestMain(m *testing.M) {
	if len(os.Args) < 2 || os.Args[1] != Word {
		os.Exit(m.Run())
	}
	Hidden = true
	answers = func(question string) (string, bool) {
		if name, ok := strings.CutPrefix(question, "save "); ok {
			return filepath.Join(os.Getenv("PI_SAVE"), cmp.Or(os.Getenv("PI_NAME"), name)), true
		}
		return os.Getenv("PI_LOGIN"), true
	}
	if n := os.Getenv("PI_MEMORY"); n != "" {
		fmt.Sscan(n, &mostMemory)
	}
	every := func(d time.Duration, f func()) {
		for {
			time.Sleep(d)
			if the != nil && the.front != nil {
				the.later(f)
			}
		}
	}
	if script := os.Getenv("PI_CLICK"); script != "" {
		go every(time.Second, func() { the.front.click(script) })
	}
	if os.Getenv("PI_CLOSE") != "" { // a person who closes the window while a file is being saved
		go every(200*time.Millisecond, func() {
			if len(the.files) > 0 && the.files[0].size() > 0 {
				the.end()
			}
		})
	}
	if d, err := time.ParseDuration(os.Getenv("PI_SLOW")); err == nil { // a slow disk, and a person who closes the window meanwhile
		really := place
		place = func(f saving) error {
			_ = os.WriteFile(f.path, []byte("half of it"), 0o600)
			the.later(the.end)
			time.Sleep(d)
			return really(f)
		}
	}
	if path := os.Getenv("PI_DRAG"); path != "" {
		go every(time.Second, func() {
			_ = os.WriteFile(path, fmt.Appendln(nil, the.front.drag(true), the.front.drag(false)), 0o600)
		})
	}
	if folder := os.Getenv("PI_SHOTS"); folder != "" { // the app never gets the bar
		n := 0
		go every(700*time.Millisecond, func() {
			n++
			_ = view{0}.photo(func(read func() (*tiles.Image, error), err error) {
				if err == nil {
					toPNG(must(read()), filepath.Join(folder, fmt.Sprintf("bar-%s-%02d.png", os.Getenv("PI_NAME"), n)))
				}
			})
		})
	}
	Main()
}

// What is different here in the common tests.
const (
	marked     = "ProIdentity Access"
	aFile      = "file:///etc/hosts"
	tellsEarly = false
)

var elsewise = map[string]string{"notification": "denied", "place": "silence"} // a window that nobody sees isn't even asked for its place

func mark(path string) string {
	b := make([]byte, 200)
	n, _ := unix.Getxattr(path, "com.apple.quarantine", b)
	return string(b[:max(n, 0)])
}

func lessMemory(t *testing.T) { t.Setenv("PI_MEMORY", fmt.Sprint(1<<30)) }

// downloads is the person's own folder.
func downloads() string { h, _ := os.UserHomeDir(); return filepath.Join(h, "Downloads") }
