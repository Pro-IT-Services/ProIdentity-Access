package remote

import (
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"proidentity/remote/agent/desk/fakedesk"
	"proidentity/remote/agent/rdp/fakewindows"
)

// A keyboard: what the person presses goes past combos, and only what that leaves goes to Windows.
type fakeKeyboard struct {
	combos
	window uintptr // in front
	down   map[uint32]bool
	here   []string // what Windows got
	there  []string // what the page was told
	beside []uint32 // the places that were held at the last key
	looked int      // at keys
}

func newKeyboard(t *testing.T) *fakeKeyboard {
	k := &fakeKeyboard{window: 1, down: map[uint32]bool{}}
	k.front = func() uintptr { return k.window }
	k.held = func(key uint32) bool { return k.down[key] }
	k.begin = func() {}
	k.take("s1", k.told)
	t.Cleanup(func() { close(k.tell) })
	return k
}

func (k *fakeKeyboard) told(c Combo) {
	said := c.Do
	if c.Key != 0 {
		said = map[string]string{"down": "+", "up": "-"}[c.Do] + names[c.Key]
	}
	k.there, k.beside = append(k.there, said), c.Held
}

var names = map[uint32]string{keyLeftWin: "Win", keyTab: "Tab", keyEsc: "Esc", keySpace: "Space", keyF4: "F4", keyPrint: "Print", keyHome: "Home", keyLeftAlt: "Alt", keyRightAlt: "AltGr", keyLeftCtrl: "Ctrl", keyLeftShift: "Shift", 0x27: "Right", 'E': "E", 'L': "L", 'A': "A"}

// press takes "+Win +E -E -Win".
func (k *fakeKeyboard) press(keys string) {
	for s := range strings.FieldsSeq(keys) {
		down := s[0] == '+'
		for key, name := range names {
			if name != s[1:] {
				continue
			}
			if k.ours() {
				k.looked++
				if k.see(key, 1, down) {
					break
				}
			}
			k.here, k.down[key] = append(k.here, s), down
		}
	}
}

func (k *fakeKeyboard) got(t *testing.T, what, here, there string) {
	t.Helper()
	synctest.Wait()
	if got := strings.Join(k.here, " "); got != here {
		t.Errorf("%s: Windows here gets %q instead of %q", what, got, here)
	}
	if got := strings.Join(k.there, " "); got != there {
		t.Errorf("%s: there comes %q instead of %q", what, got, there)
	}
	for key, down := range k.down {
		if down {
			t.Errorf("%s: %s stays pressed here", what, names[key])
		}
	}
	k.here, k.there = nil, nil
}

func TestCombinations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := newKeyboard(t)
		for _, c := range []struct{ press, here, there string }{
			{"+Win -Win", "", "+Win -Win"},
			{"+Win +E -E -Win", "", "+Win +E -E -Win"},
			{"+Win +E -Win -E", "", "+Win +E -Win -E"},
			{"+Win +Ctrl +Right -Right -Ctrl -Win +A -A", "+A -A", "+Win +Ctrl +Right -Right -Ctrl -Win"},
			{"+Ctrl +Win +Right -Right -Win -Ctrl", "+Ctrl -Ctrl", "+Win +Right -Right -Win -Ctrl"},
			// The browser tells the page of Alt, and Windows has to hear when it is let go. Everything else keeps its order.
			{"+Alt +Tab -Tab +Tab -Tab +Right -Right -Alt +A -A", "+Alt -Alt +A -A", "+Tab -Tab +Tab -Tab +Right -Right -Alt"},
			{"+Alt +Shift +Tab -Tab -Shift -Alt", "+Alt +Shift -Shift -Alt", "+Tab -Tab -Shift -Alt"},
			{"+Alt +F4 -F4 -Alt", "+Alt -Alt", "+F4 -F4 -Alt"},
			{"+Alt +Space -Space -Alt", "+Alt -Alt", "+Space -Space -Alt"},
			{"+Alt +Esc -Esc -Alt", "+Alt -Alt", "+Esc -Esc -Alt"},
			{"+Ctrl +Shift +Esc -Esc -Shift -Ctrl", "+Ctrl +Shift -Shift -Ctrl", "+Esc -Esc -Shift -Ctrl"},
			{"+Print -Print", "", "+Print -Print"},
			{"+Win +L -L -Win", "", "+Win +Ctrl -Ctrl -L -Win"}, // Windows here locks itself
			// None of these is one.
			{"+A -A +Esc -Esc +Tab -Tab +Ctrl +A -A -Ctrl +F4 -F4 +Space -Space", "+A -A +Esc -Esc +Tab -Tab +Ctrl +A -A -Ctrl +F4 -F4 +Space -Space", ""},
			{"+Ctrl +AltGr +Space -Space -AltGr -Ctrl", "+Ctrl +AltGr +Space -Space -AltGr -Ctrl", ""},
		} {
			k.press(c.press)
			k.got(t, c.press, c.here, c.there)
		}
		k.press("+Shift +AltGr +Tab") // the page may not have heard of the first two yet
		synctest.Wait()
		if slices.Sort(k.beside); !slices.Equal(k.beside, []uint32{42, 312}) {
			t.Error("held beside it:", k.beside)
		}
	})
}

// Whatever happens, this computer has its keys back, and nothing stays pressed there.
func TestCombosGiveBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		again := func(k *fakeKeyboard) { k.window = 1; k.take("s1", k.told) }
		const win = "+Win +E -E -Win"
		for what, happens := range map[string]func(*fakeKeyboard){
			"another window is in front":    func(k *fakeKeyboard) { k.window = 2 },
			"the page has given them back":  func(k *fakeKeyboard) { k.release("s1") },
			"the page hangs or has crashed": func(*fakeKeyboard) { time.Sleep(comboTime + time.Millisecond) },
		} {
			k := newKeyboard(t)
			k.press("+Win")
			happens(k)
			looked := k.looked
			k.press("+A -A " + win)
			k.got(t, what, "+A -A "+win, "+Win over")
			if k.looked != looked || !k.rest() {
				t.Errorf("%s: it still looks at keys", what)
			}
			again(k)
			k.press("+A -A " + win)
			k.got(t, what+", and then again", "+A -A", win)
		}

		k := newKeyboard(t)
		k.press("+Ctrl +Alt +Home -Home -Alt -Ctrl")
		k.got(t, "the way out", "+Ctrl +Alt -Home -Alt -Ctrl", "out")
		k.press(win)
		k.got(t, "after it", win, "")
		again(k)
		k.press("+Win +Ctrl +Alt +Home") // also with keys that Windows doesn't know of
		k.got(t, "the way out in the middle", "", "+Win +Ctrl +Alt out over")

		again(k)
		k.release("s2")
		k.press(win)
		k.got(t, "only who has them gives them back", "", win)
		k.window = 3 // no window of this app: see front
		k.front = func() uintptr { return 0 }
		k.take("s1", k.told)
		k.press(win)
		k.got(t, "another program is in front", win, "")
	})
}

// A page that hears nothing any more: Windows doesn't wait, and has its keys.
func TestFullOfCombos(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k, blocked := &fakeKeyboard{window: 1, down: map[uint32]bool{}}, make(chan struct{})
		k.front, k.held, k.begin = func() uintptr { return 1 }, func(uint32) bool { return false }, func() {}
		k.take("s1", func(Combo) { <-blocked })
		for range 100 {
			k.press("+Print -Print")
		}
		if len(k.here) == 0 {
			t.Error("Windows gets none of them")
		}
		close(blocked)
		close(k.tell)
	})
}

// Only somebody who works on a screen gets them, and only as long as it is open.
func TestWhoGetsCombos(t *testing.T) {
	_, _, a, _, d := behindWindows(t)
	begun := 0
	a.combos = &combos{front: func() uintptr { return 1 }, held: func(uint32) bool { return false }, begin: func() { begun++ }}
	if a.TakeCombos("nobody", true) == nil {
		t.Error("without a session")
	}
	p := a.desktop(t, d.ID)
	if a.TakeCombos(p.id, true) == nil || begun != 0 {
		t.Error("before the desktop is there")
	}
	p.logIn(fakewindows.Password)
	p.until("the desktop", func() bool { return p.image != nil })
	for range 2 { // the page asks again and again
		if err := a.TakeCombos(p.id, true); err != nil || begun != 1 || !a.combos.ours() {
			t.Error(err, begun)
		}
	}
	if err := a.Close(p.id); err != nil {
		t.Fatal(err)
	}
	p.until("the end", func() bool { return p.end != nil || a.session(p.id) == nil })
	if a.TakeCombos(p.id, true) == nil {
		t.Error("after its end")
	}
	if err := a.TakeCombos(p.id, false); err != nil || a.combos.ours() {
		t.Error("they stay here:", err)
	}

	s := newStandIn(t)
	pc := s.addPC("PC-RECEPTION", &fakedesk.Screen{})
	a = s.app(t, "anna")
	a.combos = &combos{front: func() uintptr { return 1 }, held: func(uint32) bool { return false }, begin: func() {}}
	for _, control := range []bool{true, false} {
		p := a.screen(t, pc, control)
		p.until("the picture", func() bool { return p.image != nil })
		if err := a.TakeCombos(p.id, true); (err == nil) != control {
			t.Errorf("a screen with control %v: %v", control, err)
		}
		_ = a.Close(p.id)
	}
}
