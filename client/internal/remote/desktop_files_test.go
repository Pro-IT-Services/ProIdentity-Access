package remote

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/remote/agent/rdp/fakewindows"
	"proidentity/remote/files"
	"proidentity/remote/screen"
	"proidentity/remote/text"
)

// desk opens a desktop with files, until the first picture. The result presses Ctrl+C there: did is what somebody has
// copied with it.
func (a *app) desk(t *testing.T, device string) (p *page, copied func(did func())) {
	t.Helper()
	p = &page{TB: t, app: a, id: must(a.Desktop(device, false, "", "", false))}
	if st := a.Next(p.id); st.Do != doApprove || !st.Approve.CopyTo || !st.Approve.CopyFrom {
		t.Fatalf("the page doesn't say that files may be copied: %+v", st)
	}
	expect(t, a.Next(p.id), doApproved, "")
	expect(t, a.Next(p.id), doLogin, "")
	p.logIn(fakewindows.Password)
	p.until("the desktop", func() bool { return p.image != nil && p.state.Now == screen.Open })
	answers := make(chan string, 9)
	go func() {
		for {
			switch st := a.Next(p.id); st.Do {
			case doCopied:
				answers <- st.Text
			case doPictures:
				_ = a.Seen(p.id, 0)
			case doEnd:
				return
			}
		}
	}()
	return p, func(did func()) {
		t.Helper()
		p.does(Act{Do: "copy", Key: "c"})
		did()
		select {
		case s := <-answers:
			if s != "" {
				t.Fatalf("a text comes instead of files: %q", s)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no answer")
		}
	}
}

// Files with a Remote Desktop, through a device in between and with our own agent in the middle: Ctrl+V, dropping and
// Ctrl+C, the list, and what stands in the recording.
func TestFilesOfADesktop(t *testing.T) {
	for _, own := range []bool{false, true} {
		t.Run(map[bool]string{false: "through a device in between", true: "on a server with our agent"}[own], func(t *testing.T) {
			var s *standIn
			var w *fakewindows.Server
			var a *app
			var d Device
			if own {
				s = newStandIn(t)
				x := s.add("SRV-WIN", "srvwin", "Windows Server 2022", true)
				w = fakewindows.New()
				x.System, x.rdp, x.Desktop = "windows-amd64", w, true
				s.may("anna", text.SessionDesktop, text.AbilityCopyTo, text.AbilityCopyFrom)
				a = s.app(t, "anna")
				a.host.Desktop = (&helpers{}).start
				d = a.one(t, "SRV-WIN")
			} else {
				s, w, a, _, d = behindWindows(t)
				s.may("anna", text.SessionTerminal, text.SessionDesktop, text.AbilityCopyTo, text.AbilityCopyFrom)
			}
			p, copied := a.desk(t, d.ID)

			here := t.TempDir()
			writeFile(t, filepath.Join(here, "offer.docx"), "an offer")
			writeFile(t, filepath.Join(here, "more", "plan.txt"), strings.Repeat("a plan ", 1000))
			a.copiesHere(filepath.Join(here, "offer.docx"), filepath.Join(here, "more"))
			for range 2 { // each Ctrl+V is an offer of its own
				if how, err := a.Put(p.id, "clipboard", Where{}); how != putPress || err != nil {
					t.Fatal(how, err)
				}
				c := a.line(t, p.id, copyDone, copyStopped)
				in, marked, _, _ := w.Came()
				if c.State != copyDone || c.How != files.Pasted || c.Of != 3 || string(in["offer.docx"]) != "an offer" || len(in["more/plan.txt"]) != 7000 || !marked["offer.docx"] {
					t.Errorf("%+v, there are %d", c, len(in))
				}
			}
			w.Explorer.Skip = "offer.docx"
			Dropped(a.Service, []string{filepath.Join(here, "offer.docx"), filepath.Join(here, "more")})
			if how, err := a.Put(p.id, "dropped", Where{Drop: true, X: 20, Y: 30}); how != putPress || err != nil {
				t.Fatal(how, err)
			}
			if c := a.line(t, p.id, copyDone, copyStopped); c.State != copyDone || c.How != files.Some || c.Files != 2 || c.Of != 3 {
				t.Errorf("one was left out there: %+v", c)
			}

			from := t.TempDir()
			writeFile(t, filepath.Join(from, "scan.pdf"), strings.Repeat("from there ", 100_000))
			chosen := must(files.Choose([]string{filepath.Join(from, "scan.pdf")}))
			defer chosen.Close()
			copied(func() { w.Copy(chosen) })
			if err := a.Take(p.id); err != nil {
				t.Fatal(err)
			}
			c := a.line(t, p.id, copyDone, copyStopped)
			if got, _ := a.Files(); c.State != copyDone || !slices.Equal(c.Names, []string{"scan.pdf"}) || len(got) != 1 || len(readFile(got[0])) != 1_100_000 {
				t.Errorf("%+v %v", c, got)
			}
			if how, _ := a.Put(p.id, "clipboard", Where{}); how != putThere {
				t.Error("what comes from there goes back:", how)
			}
			if err := a.NewFolder(p.id, 0, "x"); code(err) != codeRequest {
				t.Error("folders of a desktop:", err)
			}

			// An offer that nobody pastes is seen, and a text takes its place.
			w.Explorer.Never = true
			a.copiesHere(filepath.Join(here, "offer.docx"))
			if how, err := a.Put(p.id, "clipboard", Where{}); how != putPress || err != nil {
				t.Fatal(how, err)
			}
			waits(t, "the line that says so", func() bool { return slices.ContainsFunc(a.lines(p.id), func(c Copy) bool { return c.State == copyWaits && c.How == files.Ready }) })
			before := len(a.lines(p.id))
			p.does(Act{Do: "paste", Text: "a text"})
			waits(t, "the offer is gone", func() bool { return len(a.lines(p.id)) == before-1 })

			if err := a.Close(p.id); err != nil {
				t.Fatal(err)
			}
			s.quiet()
			o := must(a.Open(a.recordings(t).Recordings[0].ID, "a test"))
			var facts []string
			for _, m := range o.Marks {
				if m.File != nil && m.File.Over {
					facts = append(facts, m.File.Do+" "+m.File.Path+" "+m.File.Why+" "+m.File.Sum[:8])
				}
			}
			sum := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s)))[:8] }
			one, two := "to offer.docx  "+sum("an offer"), "to more/plan.txt  "+sum(strings.Repeat("a plan ", 1000))
			if want := []string{one, two, one, two, two, "from scan.pdf  " + sum(strings.Repeat("from there ", 100_000))}; !o.Complete || !slices.Equal(facts, want) {
				t.Errorf("complete: %v, %q", o.Complete, facts)
			}
		})
	}
}

// Without the rights nothing about files goes over, and the page says why.
func TestNoFilesOfADesktop(t *testing.T) {
	_, w, a, h, d := behindWindows(t)
	p := a.desktop(t, d.ID)
	p.logIn(fakewindows.Password)
	p.until("the desktop", func() bool { return p.image != nil })
	here := t.TempDir()
	writeFile(t, filepath.Join(here, "offer.docx"), "an offer")
	a.copiesHere(filepath.Join(here, "offer.docx"))
	if how, err := a.Put(p.id, "clipboard", Where{}); code(err) != fileCode+whyNoTo {
		t.Error(how, err)
	}
	if err := a.Take(p.id); code(err) != fileCode+whyNoFrom {
		t.Error(err)
	}
	if lines := h.lines(); !slices.Contains(lines, "files 0 0") || slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, "offer") || l == "list" }) {
		t.Errorf("%q", lines)
	}
	if in, _, _, _ := w.Came(); len(in) != 0 {
		t.Error("something has come:", in)
	}
}
