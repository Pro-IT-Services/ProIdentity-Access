// Package fakescanner plays a scanner, for the tests of app and device. It has no ClamAV: it is told what is in which file.
package fakescanner

import (
	"context"
	"crypto/sha256"
	"sync"

	"proidentity/remote/link"
	"proidentity/remote/scan"
	"proidentity/remote/sign"
	"proidentity/remote/text"
	"proidentity/remote/way/waytest"
)

// Scanner is one that an app reaches with a link.
type Scanner struct {
	MainKey text.Fingerprint
	Keys    text.Hash // its keys hash, as in the list
	Key     sign.Key
	// By what is in a file. Every other one is clean.
	Threat   map[string]string // the name of it
	Password map[string]string
	Not      map[string]string // why it can't be checked
	Breaks   int               // the link, instead of the result of this file. 0: never
	Slow     func()            // before each result

	mu    sync.Mutex
	Bytes int // that have come
	Files int
}

// Link is for a scan.Carrier: over the relay of w, to this scanner.
func (s *Scanner) Link(w *waytest.Server) func(context.Context, []text.ID) (*link.Conn, text.ID, error) {
	app, appKeys := w.App("PC-1")
	agent, keys := w.Agent()
	return func(ctx context.Context, _ []text.ID) (*link.Conn, text.ID, error) {
		ticket := w.Ticket(app, appKeys, agent, keys, text.Random{1})
		go func() {
			if c, err := agent.ToApp(context.Background(), ticket); err == nil {
				_ = s.Serve(context.Background(), c)
			}
		}()
		c, err := app.ToAgent(ctx, ticket, keys)
		return c, agent.Self.ID, err
	}
}

// Serve is one copy. It ends with the link.
func (s *Scanner) Serve(_ context.Context, l *link.Conn) error {
	defer l.Close()
	m, _, err := l.Channel()
	if err != nil {
		return err
	}
	say := scan.Send(m.Send)
	_, b, err := m.Receive()
	if err != nil {
		return err
	}
	begin, err := scan.Read[scan.Begin](b)
	if err != nil {
		return err
	}
	result := func(sum text.Hash, size uint64, v scan.Verdict) error {
		if s.Slow != nil {
			s.Slow()
		}
		signed, err := s.Key.Sign(text.ScanResults{MainKey: s.MainKey, Scanner: s.Keys, Copy: begin.Copy, Files: []text.ScannedFile{scan.Entry(sum, size, v)}})
		if err != nil {
			return err
		}
		return m.Send(link.ScanResults, scan.Pack(signed))
	}
	var now scan.File
	var body []byte
	var taken uint64
	waits := map[uint32]string{} // for a password
	tries := map[uint32]uint32{}
	for {
		t, b, err := m.Receive()
		if err != nil {
			return nil
		}
		switch t {
		case link.ScanFile:
			if now, err = scan.Read[scan.File](b); err != nil {
				return err
			}
			body = nil
		case link.ScanData:
			d, e := scan.Read[scan.Data](b)
			if e != nil {
				return e
			}
			body, taken = append(body, d.Bytes...), taken+uint64(len(d.Bytes))
			s.mu.Lock()
			s.Bytes += len(d.Bytes)
			s.mu.Unlock()
			err = say.Say(link.ScanState, scan.State{Number: d.Number, What: scan.Takes, Taken: taken})
		case link.ScanSent:
			d, e := scan.Read[scan.Sent](b)
			if e != nil || d.Sum != sha256.Sum256(body) {
				return e
			}
			s.mu.Lock()
			s.Files++
			breaks := s.Files == s.Breaks
			s.mu.Unlock()
			if breaks {
				return nil
			}
			if _, locked := s.Password[string(body)]; locked {
				waits[d.Number], tries[d.Number] = string(body), scan.MaxTries
				err = say.Say(link.ScanState, scan.State{Number: d.Number, What: scan.NeedsPassword, Taken: taken, Tries: scan.MaxTries})
				continue
			}
			err = result(d.Sum, now.Size, s.of(string(body)))
		case link.ScanPassword:
			p, e := scan.Read[scan.Password](b)
			if e != nil {
				return e
			}
			body := waits[p.Number]
			tries[p.Number]--
			v := s.of(body)
			if p.Password != s.Password[body] {
				v = scan.Not(scan.WhyPassword)
				if p.Password != "" && tries[p.Number] > 0 {
					err = say.Say(link.ScanState, scan.State{Number: p.Number, What: scan.NeedsPassword, Taken: taken, Tries: tries[p.Number]})
					continue
				}
			}
			err = result(sha256.Sum256([]byte(body)), uint64(len(body)), v)
		}
		if err != nil {
			return err
		}
	}
}

func (s *Scanner) of(body string) scan.Verdict {
	if t, ok := s.Threat[body]; ok {
		return scan.Verdict{Result: scan.Threat, Word: t}
	}
	if w, ok := s.Not[body]; ok {
		return scan.Not(w)
	}
	return scan.Verdict{Result: scan.Clean}
}
