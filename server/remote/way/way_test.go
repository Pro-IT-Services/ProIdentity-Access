package way_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/way"
	"proidentity/remote/way/waytest"
)

// An app asks Control through the relay, and an agent's stream stays open meanwhile.
func TestControl(t *testing.T) {
	s := waytest.New(t)
	s.Control = func(who link.Identity) http.Handler {
		m := http.NewServeMux()
		m.HandleFunc("GET /v1/app/devices", func(w http.ResponseWriter, r *http.Request) {
			if who.Role != link.App {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode([]papers.Device{{ID: text.ID{1}, Name: "SRV", Connected: true}})
		})
		m.HandleFunc("GET /v1/agent/events", func(w http.ResponseWriter, r *http.Request) {
			for i := range 2 {
				_ = json.NewEncoder(w).Encode(papers.Event{Do: papers.DoValue, Session: text.ID{byte(i + 1)}})
				w.(http.Flusher).Flush()
			}
			<-r.Context().Done()
		})
		return m
	}
	agent, _ := s.Agent()
	c, err := agent.ToControl(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h := way.Requests(c)
	events, err := h.Get("http://control/v1/agent/events")
	if err != nil {
		t.Fatal(err)
	}
	lines := json.NewDecoder(events.Body)
	for i := range 2 {
		var e papers.Event
		if err := lines.Decode(&e); err != nil || e.Session != (text.ID{byte(i + 1)}) || e.Do != papers.DoValue {
			t.Fatal(e, err)
		}
	}
	if r, err := h.Get("http://control/v1/app/devices"); err != nil || r.StatusCode != http.StatusForbidden {
		t.Error(r, err)
	}

	app, _ := s.App("PC-1")
	a, err := app.ToControl(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r, err := way.Requests(a).Get("http://control/v1/app/devices")
	if err != nil {
		t.Fatal(err)
	}
	var list []papers.Device
	if err := json.NewDecoder(r.Body).Decode(&list); err != nil || len(list) != 1 || list[0].Name != "SRV" || r.ProtoMajor != 2 {
		t.Error(list, r.Proto, err)
	}

	c.Close()
	if _, err := io.ReadAll(events.Body); err == nil {
		t.Error("the stream outlives its connection")
	}
	if _, err := h.Get("http://control/v1/agent/events"); err == nil {
		t.Error("a request without a connection")
	}
}

// A hacked server hands out a certificate for the same device with keys of its own.
func TestOtherKeys(t *testing.T) {
	s := waytest.New(t)
	app, appKeys := s.App("PC-1")
	agent, keys := s.Agent()
	_, others := s.Agent()
	value := text.Random{1}
	ticket := s.Ticket(app, appKeys, agent, others, value)
	if _, err := app.ToAgent(t.Context(), ticket, keys); err == nil || !strings.Contains(err.Error(), "another device") {
		t.Error("a ticket for other keys than the remembered ones:", err)
	}
	go func() { _, _ = agent.ToApp(context.Background(), ticket) }()
	if _, err := app.ToAgent(t.Context(), ticket, others); err == nil || !strings.Contains(err.Error(), "other keys") {
		t.Error("the device has other keys than the ticket:", err)
	}

	// The same on the other side: the ticket names another key of this app.
	ticket = s.Ticket(app, text.Hash{1}, agent, keys, value)
	done := make(chan error, 1)
	go func() { _, err := agent.ToApp(context.Background(), ticket); done <- err }()
	if c, err := app.ToAgent(t.Context(), ticket, keys); err == nil {
		defer c.Close()
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "other keys") {
		t.Error("an app with other keys than the ticket:", err)
	}
}

func TestTicket(t *testing.T) {
	s := waytest.New(t)
	app, appKeys := s.App("PC-1")
	agent, keys := s.Agent()
	sum, _ := text.Sum(keys)
	value := text.Random{1}
	ticket := s.Ticket(app, appKeys, agent, keys, value)
	if err := ticket.ForAgent(agent.Self.ID, sum, "SRV-TEST", value); err != nil {
		t.Error(err)
	}
	if ticket.ForAgent(agent.Self.ID, sum, "SRV-TEST", text.Random{2}) == nil || ticket.ForAgent(agent.Self.ID, sum, "SRV-2", value) == nil ||
		ticket.ForAgent(app.Self.ID, sum, "SRV-TEST", value) == nil || ticket.ForAgent(agent.Self.ID, appKeys, "SRV-TEST", value) == nil {
		t.Error("the agent takes a ticket that isn't for it")
	}
	if ticket.Fresh(time.Now()) != nil || ticket.Fresh(time.Now().Add(2*papers.TicketAge)) == nil || ticket.Fresh(time.Now().Add(-time.Minute)) == nil {
		t.Error("age of a ticket")
	}
	if _, err := papers.OpenTicket(waytest.New(t).Working, ticket.Signed); err == nil {
		t.Error("a ticket of another server")
	}
}

// A device joins, asks how it stands, and gets no answer that belongs to another question.
func TestQuestions(t *testing.T) {
	s := waytest.New(t)
	agent, keys := s.Agent()
	sum, _ := text.Sum(keys)
	head := text.QuestionHead{MainKey: s.Working.MainKey, Keys: sum, Random: text.Random{7}, List: 1}
	join := text.QuestionJoin{QuestionHead: head, Public: keys.Keys, HPKE: keys.HPKE, WireGuard: keys.WireGuard, Installer: text.ID{1}, CodeProof: text.Hash{2},
		Computer: "srv", System: "linux-amd64", SystemVersion: "Debian 12", AgentVersion: "0.1", Way: "internal"}
	signed, err := agent.Key.Sign(join)
	if err != nil {
		t.Fatal(err)
	}
	if _, got, err := papers.OpenJoin(s.Working.MainKey, signed); err != nil || got != keys {
		t.Error(err)
	}
	stranger, _ := s.Agent()
	if signed, err = stranger.Key.Sign(join); err != nil {
		t.Fatal(err)
	}
	if _, _, err := papers.OpenJoin(s.Working.MainKey, signed); err == nil {
		t.Error("somebody joins with the keys of another device")
	}

	known := func(h text.Hash) (text.Pair, bool) { return keys.Keys, h == sum }
	signed, _ = agent.Key.Sign(text.QuestionStatus{QuestionHead: head, AgentVersion: "0.1"})
	if _, err := papers.OpenQuestion[text.QuestionStatus](s.Working.MainKey, signed, known); err != nil {
		t.Error(err)
	}
	signed, _ = stranger.Key.Sign(text.QuestionStatus{QuestionHead: head, AgentVersion: "0.1"})
	if _, err := papers.OpenQuestion[text.QuestionStatus](s.Working.MainKey, signed, known); err == nil {
		t.Error("a question in the name of another device")
	}

	settings, err := s.Private.Settings.Key()
	if err != nil {
		t.Fatal(err)
	}
	answer, _ := settings.Sign(text.AnswerStatus{AnswerHead: text.AnswerHead{MainKey: s.Working.MainKey, Keys: sum, Random: head.Random, Time: 1, Result: "waiting"}, AskAgain: 10})
	if a, err := papers.OpenAnswer[text.AnswerStatus](s.Working, sum, head.Random, answer); err != nil || a.Result != "waiting" {
		t.Error(a, err)
	}
	if _, err := papers.OpenAnswer[text.AnswerStatus](s.Working, sum, text.Random{8}, answer); err == nil {
		t.Error("an answer to an earlier question")
	}
}

// Several requests at the same moment, before the first one has made the link its own. There is
// only one connection, so the others wait for it. An open stream doesn't hold them up.
func TestAtOnce(t *testing.T) {
	s := waytest.New(t)
	s.Control = func(link.Identity) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/stream" {
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}
		})
	}
	app, _ := s.App("PC-1")
	for range 10 {
		c, err := app.ToControl(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		h, got := way.Requests(c), make(chan error)
		for _, path := range []string{"/stream", "/a", "/b", "/c", "/d"} {
			go func() {
				_, err := h.Get("http://control" + path)
				got <- err
			}()
		}
		for range 5 {
			if err := <-got; err != nil {
				t.Error(err)
			}
		}
		c.Close()
	}
}
