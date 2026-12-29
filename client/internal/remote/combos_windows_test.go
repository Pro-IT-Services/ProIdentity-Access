package remote

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// With the real keyboard of a Windows where somebody is signed in. It presses keys that open menus and windows
// there, so only by hand and only on a test machine, with PI_KEYBOARD=1.
func TestRealKeyboard(t *testing.T) {
	if os.Getenv("PI_KEYBOARD") == "" {
		t.Skip("only by hand, with PI_KEYBOARD")
	}
	const visible, up = 0x90000000, 2 // WS_POPUP
	sendInput, toFront := user32.NewProc("SendInput"), user32.NewProc("SetForegroundWindow")
	press := func(keys string) {
		for s := range strings.FieldsSeq(keys) {
			for key, name := range names {
				if name == s[1:] {
					in := struct {
						kind, _   uint32
						key, scan uint16
						flags     uint32
						_         [6]uint32
					}{kind: 1, key: uint16(key)}
					if s[0] == '-' {
						in.flags = up
					}
					if n, _, err := sendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in)); n != 1 {
						t.Fatal("SendInput:", err)
					}
					time.Sleep(30 * time.Millisecond)
				}
			}
		}
		time.Sleep(700 * time.Millisecond)
	}

	windowOf := make(chan uintptr)
	go func() { // the app's window
		runtime.LockOSThread()
		class, _ := windows.UTF16PtrFromString("EDIT")
		w, _, _ := user32.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(class)), 0, visible, 100, 100, 600, 400, 0, 0, 0, 0)
		windowOf <- w
		var message [64]byte
		for {
			pGetMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
			user32.NewProc("DispatchMessageW").Call(uintptr(unsafe.Pointer(&message)))
		}
	}()
	window := <-windowOf
	ourTurn := func() {
		t.Helper()
		press("+Ctrl -Ctrl") // Windows puts a window in front only for who has the last word
		toFront.Call(window)
		time.Sleep(300 * time.Millisecond)
		if keyboard.front() != window {
			t.Fatal("the window doesn't come to the front")
		}
	}
	var mu sync.Mutex
	var got []string
	tell := func(c Combo) {
		mu.Lock()
		defer mu.Unlock()
		k := fakeKeyboard{}
		k.told(c)
		if got = append(got, k.there...); c.Do == "down" && c.Place == 0 {
			t.Errorf("%+v has no place", c)
		}
	}
	said := func() string {
		mu.Lock()
		defer mu.Unlock()
		defer func() { got = nil }()
		return strings.Join(got, " ")
	}

	ourTurn()
	keyboard.take("s1", tell)
	time.Sleep(300 * time.Millisecond) // its thread begins
	for keys, want := range map[string]string{
		"+Win -Win": "+Win -Win", "+Win +E -E -Win": "+Win +E -E -Win", "+Alt +Tab -Tab -Alt": "+Tab -Tab -Alt", "+Alt +F4 -F4 -Alt": "+F4 -F4 -Alt",
		"+Alt +Space -Space -Alt": "+Space -Space -Alt", "+Ctrl +Esc -Esc -Ctrl": "+Esc -Esc -Ctrl", "+Print -Print": "+Print -Print", "+Win +L -L -Win": "+Win +Ctrl -Ctrl -L -Win", "+A -A": "",
	} {
		keyboard.take("s1", tell)
		press(keys)
		if s := said(); s != want || keyboard.front() != window {
			t.Errorf("%s: there comes %q instead of %q, and the window is in front: %v", keys, s, want, keyboard.front() == window)
		}
		for key, name := range names {
			if keyboard.held(key) {
				t.Errorf("%s: %s stays pressed", keys, name)
			}
		}
	}

	// Another program comes to the front while a key is held.
	keyboard.take("s1", tell)
	press("+Win")
	other := exec.Command("notepad.exe")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer other.Process.Kill()
	press("+Ctrl -Ctrl")
	time.Sleep(2 * time.Second)
	if keyboard.front() == window {
		t.Fatal("the other program isn't in front")
	}
	press("+A -A -Win")
	if s := said(); !strings.HasSuffix(s, "over") || strings.Contains(s, "A") || !keyboard.rest() {
		t.Errorf("a key of another program: %q", s)
	}

	// The page hangs: after two seconds the Start menu opens here again.
	ourTurn()
	said()
	keyboard.take("s1", tell)
	time.Sleep(comboTime + 300*time.Millisecond)
	press("+Win -Win")
	if s := said(); s != "" || keyboard.front() == window {
		t.Errorf("this computer has no Windows key: %q", s)
	}
	press("+Esc -Esc")
}
