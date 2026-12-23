//go:build windows

package platform

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

// What Windows is told decides whether it restarts the service: a requested
// stop must never look like a failure, not even one that hangs.
func TestServiceExitCodes(t *testing.T) {
	orig := stopTimeout
	stopTimeout = 50 * time.Millisecond
	defer func() { stopTimeout = orig }()

	run := func(h *handler, stop bool) uint32 {
		t.Helper()
		requests, states := make(chan svc.ChangeRequest, 1), make(chan svc.Status, 8)
		if stop {
			requests <- svc.ChangeRequest{Cmd: svc.Stop}
		}
		code := make(chan uint32, 1)
		go func() { _, c := h.Execute(nil, requests, states); code <- c }()
		select {
		case c := <-code:
			return c
		case <-time.After(5 * time.Second):
			t.Fatal("the service doesn't stop")
			return 0
		}
	}
	forever := func() error { select {} }

	if c := run(&handler{run: forever, stop: func() {}}, true); c != 0 {
		t.Errorf("stop: exit code %d", c)
	}
	if c := run(&handler{run: forever, stop: func() { select {} }}, true); c != 0 {
		t.Errorf("stop that hangs: exit code %d", c)
	}
	if c := run(&handler{run: func() error { return errors.New("pipe taken") }}, false); c == 0 {
		t.Error("a failure looks like a normal stop, so Windows wouldn't restart the service")
	}
}
