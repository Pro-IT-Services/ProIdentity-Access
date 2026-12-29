//go:build linux && lab

package remote

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// A company with one admin: one touch and it counts, without root and without anybody else, but everybody who may confirm hears of it.
// Only a new security key waits until the same person has confirmed it once more. Then there are two, and they choose two people.
func TestOneAdmin(t *testing.T) {
	m := newMachine(t)
	m.alone, m.one = true, true
	m.startAll()
	boss := m.boss()
	told := m.tells()
	d := m.joined("computer")
	check(t, m.add(d.Code(), "SRV-ONE"))
	if said, err := d.Status(); err != nil || said != "accepted" {
		t.Error("the device waits:", said, err)
	}
	if l := told.one(t, "Rights, keys or devices"); !strings.HasPrefix(l, `Rights, keys or devices have changed|u0|What: the device "SRV-ONE"`) {
		t.Error(l)
	}
	refused(t, papers.CodeTooFew, func() error { // a hacked app marks a device
		c := boss.List.Change(uint64(time.Now().Unix()))
		c.Critical = []text.AccessCritical{{Device: boss.List.Devices[0].Keys, Through: boss.List.Devices[0].Keys, Others: 1}}
		s, _, err := boss.Token.Sign(t.Context(), c, access.Keys(boss.List.People[0]), nil)
		check(t, err)
		step, err := access.StepOf(c, s)
		check(t, err)
		return boss.Call("POST", "/v1/app/access", papers.NewStep{Step: step}, nil)
	}())

	carla := m.newcomer("u3")
	r, err := carla.Register(t.Context())
	check(t, err)
	if said, no := m.c.run([]string{"confirm", codeOf(r)}); no == 0 || !strings.Contains(said, "nobody has to type a code") {
		t.Error("root is asked for a colleague:", said)
	}
	check(t, m.manager(r))
	number := boss.List.Number
	if l := told.one(t, "A change waits"); !strings.HasPrefix(l, `A change waits to be confirmed|u0|What: "carla" is a new person`) || !strings.Contains(l, "security key") {
		t.Error(l)
	}
	refused(t, papers.CodeNotAllowed, carla.Call("GET", "/v1/app/alerts", nil, nil))
	check(t, boss.Answer(t.Context(), number, true))
	if l := m.lastLog(papers.AlertChanged); !strings.HasPrefix(l, `proposed by "somebody", confirmed by "somebody": "carla" is a new person`) {
		t.Error(l)
	}
	check(t, carla.Load())
	if m.c.list.Two || !m.c.panelRights().OneAdmin {
		t.Error("there are two people now, although nobody has chosen that")
	}

	// She chooses two people with one touch, and no longer does anybody anything alone. Back need both.
	told = m.tells()
	choose := func(oneAdmin bool) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) { m.c.list.Choose(c, oneAdmin) }
	}
	check(t, carla.Change(t.Context(), choose(false), nil))
	if l := told.one(t, "Rights, keys"); !strings.HasPrefix(l, "Rights, keys or devices have changed|u0,u3|What: whatever gives something needs two people from now on|Who: carla") {
		t.Error(l)
	}
	if !m.c.list.Two || m.c.panelRights().OneAdmin {
		t.Error("it is still one admin")
	}
	check(t, boss.Change(t.Context(), choose(true), nil))
	number = boss.List.Number
	if m.c.list.Settings.OneAdmin || len(m.c.list.Waiting) != 1 {
		t.Fatal("one of two is enough to be alone")
	}
	if err := boss.Answer(t.Context(), number, true); err == nil {
		t.Error("he says yes to himself")
	}
	check(t, carla.Answer(t.Context(), number, true))
	if !m.c.list.Settings.OneAdmin {
		t.Error("both want one admin, and nothing happens")
	}

	// It stays so after a new start of the server, which reads every step again.
	_, l, err := readRights(m.host().State, m.c.working())
	if err != nil || !l.Settings.OneAdmin || l.Two || !slices.Equal(l.Devices, m.c.list.Devices) {
		t.Error("after a new start:", err)
	}
	if err := boss.Load(); err != nil || errors.Is(boss.List.After(boss.List.Change(1)), access.ErrOneAdmin) {
		t.Error(err)
	}
}
