//go:build linux

package remote

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"proidentity/internal/remotehook"
)

// fakeCodes is the sign-in part with a phone for everybody. A right code is "phone of u0 1", with a number that nobody has used.
type fakeCodes struct {
	mu    sync.Mutex
	which map[string]string // another one than "phone of ID"
	used  map[string]bool
	n     int
	asked int
	away  bool
}

func (f *fakeCodes) Which(person string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if w, ok := f.which[person]; ok {
		return w, nil
	}
	return "phone of " + person, nil
}

func (f *fakeCodes) Check(person, which, code string) (remotehook.Verdict, error) {
	now, _ := f.Which(person)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked++
	switch {
	case f.away:
		return remotehook.CodeWrong, errors.New("nobody answers")
	case now != which:
		return remotehook.CodeOther, nil
	case !strings.HasPrefix(code, now+" "):
		return remotehook.CodeWrong, nil
	case f.used[code]:
		return remotehook.CodeUsed, nil
	}
	f.used[code] = true
	return remotehook.CodeRight, nil
}

func (f *fakeCodes) Reset(person string) error { f.set(person, ""); return nil }

func (f *fakeCodes) set(person, which string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.which[person] = which
}

func (f *fakeCodes) looks() int { f.mu.Lock(); defer f.mu.Unlock(); return f.asked }

// phone gives a new code of this person's phone each time.
func (f *fakeCodes) phone(person string) func() string {
	return func() string {
		w, _ := f.Which(person)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.n++
		return fmt.Sprint(w, " ", f.n)
	}
}
