package dashboard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wg-client/internal/managed"
)

func TestStorePerAccount(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	const srv = "https://vpn.example.com"
	reply := &managed.Dashboards{
		Dashboards: []managed.Dashboard{{ID: "d1", Name: "Company", Items: []managed.DashboardItem{{ID: "i1", Kind: "link", Title: "Intranet", URL: "https://intranet"}}}},
		Version:    "v1",
	}
	if err := s.SaveReply(srv, "alice", reply); err != nil {
		t.Fatal(err)
	}
	got := s.Load(srv, "alice")
	if got.Reply == nil || got.Reply.Version != "v1" || got.FetchedAt == 0 {
		t.Fatalf("Load = %+v", got)
	}
	if it, ok := got.Reply.FindItem("i1"); !ok || it.Title != "Intranet" {
		t.Fatalf("FindItem = %+v %v", it, ok)
	}
	// Another account sees nothing of alice's.
	if other := s.Load(srv, "bob"); other.Reply != nil {
		t.Fatalf("bob sees alice's dashboards")
	}
	if other := s.Load("https://other.example.com", "alice"); other.Reply != nil {
		t.Fatalf("other server sees alice's dashboards")
	}
	// The file name doesn't carry the username.
	entries, _ := os.ReadDir(filepath.Join(dir, "dashboards"))
	for _, e := range entries {
		if strings.Contains(e.Name(), "alice") {
			t.Errorf("file name %q contains the username", e.Name())
		}
	}

	// Confirmations: per item and exact target, kept across replies.
	if s.IsConfirmed(srv, "alice", "i2", `\\files\public`) {
		t.Fatal("confirmed before confirming")
	}
	if err := s.Confirm(srv, "alice", "i2", `\\files\public`); err != nil {
		t.Fatal(err)
	}
	if !s.IsConfirmed(srv, "alice", "i2", `\\files\public`) {
		t.Fatal("confirmation not remembered")
	}
	if s.IsConfirmed(srv, "alice", "i2", `\\files\other`) {
		t.Fatal("a changed target must be confirmed again")
	}
	if s.IsConfirmed(srv, "bob", "i2", `\\files\public`) {
		t.Fatal("confirmation leaked to another account")
	}
	if err := s.SaveReply(srv, "alice", reply); err != nil {
		t.Fatal(err)
	}
	if !s.IsConfirmed(srv, "alice", "i2", `\\files\public`) {
		t.Fatal("a new reply dropped the confirmations")
	}

	// Sign-out deletes the account's data.
	_ = s.SaveReply(srv, "bob", reply)
	if err := s.Delete(srv, "alice"); err != nil {
		t.Fatal(err)
	}
	if c := s.Load(srv, "alice"); c.Reply != nil || len(c.Confirmed) != 0 {
		t.Fatal("data left after sign-out")
	}
	if s.Load(srv, "bob").Reply == nil {
		t.Fatal("signing alice out removed bob's cache")
	}
	if err := s.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "dashboards")); !os.IsNotExist(err) {
		t.Fatal("DeleteAll left the folder")
	}
}
