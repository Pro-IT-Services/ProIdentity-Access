package access_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"proidentity/remote/access"
	"proidentity/remote/appside"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/way/waytest"
)

// waits is a computer that has asked with an installer.
func waits(t *testing.T, s *waytest.Server, group text.ID, name, address string, change func(*text.QuestionJoin)) (papers.WaitingDevice, text.Hash) {
	t.Helper()
	d, keys := s.Agent()
	sum := vectors.Must(text.Sum(keys))
	code, user := papers.NewJoinCode(), `EXAMPLE\anna`
	q := text.QuestionJoin{QuestionHead: text.QuestionHead{MainKey: s.Working.MainKey, Keys: sum, Random: text.Random{1}}, Public: keys.Keys, HPKE: keys.HPKE, WireGuard: keys.WireGuard,
		Installer: papers.JoinID(code), CodeProof: papers.CodeProof(papers.CodeKey(code), sum), Computer: name, System: "windows-amd64", SystemVersion: "10.0.26100", AgentVersion: "0.9.3", Way: "internal", Group: &group, User: &user}
	if change != nil {
		change(&q)
	}
	return papers.WaitingDevice{Question: vectors.Must(d.Key.Sign(q)), Address: address, Asked: 5}, sum
}

// Two people let in many at once with one touch each. What doesn't fit stands apart, and the entries say that nobody has
// compared a code.
func TestManyAtOnce(t *testing.T) {
	x := newCompany(t)
	other := papers.NewID()
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: other, Name: "Warehouse"}} }))
	group := x.Group.ID
	var list []papers.WaitingDevice
	add := func(group text.ID, name, address string, change func(*text.QuestionJoin)) {
		w, _ := waits(t, x.s, group, name, address, change)
		list = append(list, w)
	}
	add(group, "PC-02", "192.168.1.22", nil)
	add(group, "PC-01", "fd00::21", func(q *text.QuestionJoin) { q.User = nil })
	add(other, "PC-03", "192.168.1.23", nil)
	add(group, "srv-db01", "192.168.1.24", nil) // the list has SRV-DB01
	add(group, "PC-05", "192.168.1.25", nil)
	add(group, "pc-05", "192.168.1.26", nil)
	add(group, "PC-07", "198.51.100.7", nil)
	add(group, "PC-08", "192.168.1.28", func(q *text.QuestionJoin) { q.LostKeys = true })
	add(group, "PC-09", "192.168.1.29", func(q *text.QuestionJoin) { q.Group = nil })
	add(group, "PC-11", "100.64.1.1", nil) // of an internet provider
	add(group, "PC-12", "100.64.2.1", nil)
	list[len(list)-1].VPN = true
	add(group, "PC-13", "198.51.100.8", nil)
	list[len(list)-1].Outside = true
	add(group, "PC-14", "192.168.1.31", nil) // somebody prepares it in the company
	list[len(list)-1].Outside = true
	add(group, "PC-10", "192.168.1.30", nil)
	list[len(list)-1].Question.Classic = list[0].Question.Classic // not signed by its own keys

	all := appside.Newcomers(x.List, group, list, []string{"SRV-DB01"})
	got := map[string]string{}
	for _, n := range all {
		got[n.Name] = n.Apart
	}
	if want := map[string]string{"PC-01": "", "PC-02": "", "PC-03": appside.ApartGroup, "srv-db01": appside.ApartName, "PC-05": appside.ApartName, "pc-05": appside.ApartName,
		"PC-07": appside.ApartAddress, "PC-11": appside.ApartAddress, "PC-12": "", "PC-08": appside.ApartLost, "PC-13": appside.ApartOutside, "PC-14": appside.ApartOutside, "PC-09": appside.ApartOne}; !reflect.DeepEqual(got, want) {
		t.Errorf("%v, not\n%v", got, want)
	}
	if all[0].Name != "PC-01" || all[0].User != "" || all[1].User != `EXAMPLE\anna` || all[1].Address != "192.168.1.22" {
		t.Errorf("those that fit don't come first, or without user and address: %+v", all[:2])
	}
	for _, n := range all[3:] {
		if _, err := appside.LetIn(&text.ApprovalAccess{}, group, []appside.Newcomer{n}); (err == nil) != (n.Apart == appside.ApartAddress || n.Apart == appside.ApartOutside) {
			t.Errorf("%s: %v", n.Name, err)
		}
	}
	if _, err := appside.LetIn(&text.ApprovalAccess{}, group, make([]appside.Newcomer, papers.MostAtOnce+1)); err == nil {
		t.Error("more than a person can look at")
	}

	var entries []papers.Bytes
	s := x.Step(t, x.Admin, func(c *text.ApprovalAccess) { entries = vectors.Must(appside.LetIn(c, group, all[:2])) })
	c := vectors.Must(text.Read[text.ApprovalAccess](s.Text))
	facts, err := x.List.Facts(c, func(h text.AccessDeviceHash) (access.Entry, bool) {
		for _, b := range entries {
			if e, err := access.EntryOf(x.List.MainKey, h, b); err == nil {
				return e, true
			}
		}
		return access.Entry{}, false
	})
	if err != nil || len(facts) != 2 || facts[0].Name != "PC-01" || !facts[0].NotCompared || facts[1].Code != all[1].Code {
		t.Errorf("what the second person reads: %+v, %v", facts, err)
	}
	before := len(x.List.Devices)
	x.Next(t, s)
	if len(x.List.Devices) != before || len(x.List.Waiting) != 1 {
		t.Fatal("one person alone has let them in")
	}
	x.Next(t, x.Answer(t, x.Second, x.List.Number, true))
	for _, b := range entries {
		if d, err := x.List.Device(b); err != nil || d.Compared {
			t.Error(d.Name, err)
		}
	}
}

func TestCompared(t *testing.T) {
	x := newCompany(t)
	put := func(name string, group text.ID, compared bool) func(*text.ApprovalAccess) {
		h := vectors.Must(access.HashOf(text.AccessDevice{KeyAgent: x.d.keys, Name: name, Group: group, Compared: compared}))
		x.names[h] = access.Entry{Name: name, Group: group, NotCompared: !compared}
		return func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{h} }
	}
	group, code := x.Group.ID, text.ShortCode(vectors.Must(text.Sum(x.d.keys)))
	same := access.Fact{What: access.FactDevice, More: true, Name: "DB", Was: "SRV-DB01", Group: "Servers", WasGroup: "Servers", Code: code, NotCompared: true}
	for name, c := range map[string]struct {
		change func(*text.ApprovalAccess)
		want   []access.Fact
	}{
		"not compared any more": {put("SRV-DB01", group, false), []access.Fact{{What: access.FactCompared, Name: "SRV-DB01", Group: "Servers", Code: code}}},
		"and with another name": {put("DB", group, false), []access.Fact{{What: access.FactCompared, Name: "DB", Group: "Servers", Code: code}, same}},
	} {
		facts, err := x.List.Facts(changed(x.List, c.change), x.entry)
		if err != nil || !reflect.DeepEqual(facts, c.want) {
			t.Errorf("%s: %+v, %v", name, facts, err)
		}
	}
	// A device that nobody has compared can't become a critical one, also not in the same change.
	critical := func(c *text.ApprovalAccess) {
		c.Critical = []text.AccessCritical{{Device: x.List.Devices[0].Keys, Through: x.List.Devices[0].Keys, Others: 1}}
	}
	if _, err := x.List.Facts(changed(x.List, critical), x.entry); err != nil {
		t.Error(err)
	}
	if _, err := x.List.Facts(changed(x.List, func(c *text.ApprovalAccess) { put("SRV-DB01", group, false)(c); critical(c) }), x.entry); !errors.Is(err, access.ErrNotShown) {
		t.Error("a critical device that nobody has compared:", err)
	}
	x.Add(t, x.Step(t, x.Admin, put("SRV-DB01", group, false)))
	if _, err := x.List.Facts(changed(x.List, critical), x.entry); !errors.Is(err, access.ErrNotShown) {
		t.Error("a critical device that nobody has compared, later:", err)
	}
	if facts, err := x.List.Facts(changed(x.List, put("SRV-DB01", group, true)), x.entry); err != nil || len(facts) != 1 || facts[0].What != access.FactCompared || !facts[0].More {
		t.Errorf("compared: %+v, %v", facts, err)
	}
}

// Where the devices ask needs two people, and everybody who signs reads it.
func TestAddress(t *testing.T) {
	x := newCompany(t)
	moved := func(address string) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) { s := *x.List.Settings; s.Address = &address; c.Settings = &s }
	}
	c := changed(x.List, moved("https://new.example.com"))
	facts, err := x.List.Facts(c, x.entry)
	if err != nil || !reflect.DeepEqual(facts, []access.Fact{{What: access.FactAddress, More: true, Name: "https://new.example.com"}}) || x.List.Needs(c) != 2 {
		t.Errorf("%+v, %v, %d people", facts, err, x.List.Needs(c))
	}
	x.Add(t, x.Step(t, x.Admin, moved("https://new.example.com")))
	if a := x.List.Settings.Address; a == nil || *a != "https://new.example.com" {
		t.Error("it doesn't stand in the list")
	}
	if err := x.List.After(changed(x.List, moved("http://new.example.com"))); err == nil || !strings.Contains(err.Error(), "address") {
		t.Error("without encryption:", err)
	}
}
