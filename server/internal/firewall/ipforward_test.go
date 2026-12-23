package firewall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIPForwardAlreadyOnNeedsNoWrite(t *testing.T) {
	dir := t.TempDir()
	on := filepath.Join(dir, "ip_forward")
	if err := os.WriteFile(on, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ensureIPForward(on); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(on)
	if string(got) != "1\n" {
		t.Fatalf("rewrote a value that was already on: %q", got)
	}
}

func TestIPForwardOffIsTurnedOn(t *testing.T) {
	off := filepath.Join(t.TempDir(), "ip_forward")
	if err := os.WriteFile(off, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ensureIPForward(off); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(off)
	if strings.TrimSpace(string(got)) != "1" {
		t.Fatalf("still off: %q", got)
	}
}

func TestIPForwardThatCantBeTurnedOnIsAnError(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	err := ensureIPForward(filepath.Join(file, "ip_forward"))
	if err == nil || !strings.Contains(err.Error(), "net.ipv4.ip_forward=1") {
		t.Fatalf("got %v", err)
	}
}
