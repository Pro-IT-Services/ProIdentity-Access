// Package scanner is the service that checks files for everybody (docs/internal/first-terminal.md, "The scanner"). It has the keys and the
// network, and never looks into a file itself: it passes the bytes on into a box (package box), signs what comes of it, and proves again and
// again with harmless files that all of it works.
package scanner

import (
	"cmp"
	"context"
	"errors"
	"io"
	"log"
	"sync"
	"time"

	"proidentity/remote/scan"
	"proidentity/remote/text"
)

// Box is box.Box: one for one copy. After an error of any call it is gone.
type Box interface {
	io.Writer // bytes of the present file
	Look(secret string, within time.Duration) (v scan.Verdict, asks bool, err error)
	Next() error
	Alive() bool
	Close()
}

// Service is one scanner. Whoever makes it sets the first fields. Agent sets the others before Run.
type Service struct {
	Boxes int // that wait at the same time, with loaded signatures
	// Start gives one that has loaded the signatures in this folder.
	Start  func(ctx context.Context, signatures string) (Box, error)
	Newest func() (Signatures, error)
	Engine func() string // version of ClamAV
	Eset   bool          // whoever has set this scanner up has chosen ESET, too. Then Start gives a *Both

	MainKey text.Fingerprint
	Self    text.Hash
	Sign    func(text.Labeled) (text.Signed, error)
	Changed func() // something in State is another one now

	once    sync.Once
	ready   chan *lent
	proven  chan struct{} // closed when there was a first proof
	prove   chan struct{} // do it now
	mu      sync.Mutex
	newest  Signatures
	renewed chan struct{} // closed when there are newer ones
	wrong   string        // why the last proof wasn't right. Empty: it was
	eset    scan.EsetSaid // how ESET was then
	virus   time.Time     // when it has last found the test virus
	busy    int           // boxes in the hands of a copy
}

// Signatures are ClamAV's, as they lie in a folder.
type Signatures struct {
	Folder string
	Made   time.Time // as ClamAV's makers have signed it
	Name   string    // another one for each state of them
}

// lent is a box in the hands of one copy.
type lent struct {
	Box
	Signatures
	back chan struct{}
}

// Tests are faster.
var (
	lookEvery  = 30 * time.Second // for new signatures
	proofEvery = time.Hour
	startAgain = 10 * time.Second // after a box couldn't be started
	aliveEvery = 5 * time.Second
	proofTime  = 10 * time.Minute // to get a box for it
	samples    = scan.Samples
)

func (s *Service) init() {
	s.once.Do(func() {
		s.ready, s.proven, s.prove, s.renewed, s.wrong = make(chan *lent), make(chan struct{}), make(chan struct{}, 1), make(chan struct{}), scan.WhyProof
	})
}

// Run keeps boxes ready until ctx ends.
func (s *Service) Run(ctx context.Context) {
	s.init()
	var all sync.WaitGroup
	defer all.Wait()
	s.look()
	for range s.Boxes {
		all.Go(func() { s.keep(ctx) })
	}
	all.Go(func() { s.proves(ctx) })
	for ctx.Err() == nil {
		sleep(ctx, lookEvery)
		s.look()
	}
}

// Proven is closed as soon as there was a proof, whatever has come of it.
func (s *Service) Proven() <-chan struct{} { s.init(); return s.proven }

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-time.After(d):
	case <-ctx.Done():
	}
}

// look notes new signatures. Boxes that wait are made anew then, and the proof as well.
func (s *Service) look() {
	n, err := s.Newest()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || n.Name == s.newest.Name {
		return
	}
	log.Printf("signatures of %s", n.Made.UTC().Format("2006-01-02 15:04 UTC"))
	s.newest = n
	close(s.renewed)
	s.renewed = make(chan struct{})
	s.again()
}

// again has the next proof come now.
func (s *Service) again() {
	select {
	case s.prove <- struct{}{}:
	default:
	}
}

// keep is one box after the other.
func (s *Service) keep(ctx context.Context) {
	for said := ""; ctx.Err() == nil; {
		s.mu.Lock()
		have, renewed := s.newest, s.renewed
		s.mu.Unlock()
		if have.Folder == "" { // the first ones are still on their way
			select {
			case <-renewed:
			case <-ctx.Done():
			}
			continue
		}
		b, err := s.Start(ctx, have.Folder)
		if err != nil {
			if ctx.Err() == nil && err.Error() != said {
				said = err.Error()
				log.Printf("a box can't be started: %s", said)
			}
			sleep(ctx, startAgain)
			continue
		}
		said = ""
		l := &lent{Box: b, Signatures: have, back: make(chan struct{})}
		for waits := true; waits; {
			select {
			case s.ready <- l:
				s.uses(1)
				<-l.back
				s.uses(-1)
				waits = false
			case <-renewed:
				waits = false
			case <-ctx.Done():
				waits = false
			case <-time.After(aliveEvery):
				if waits = b.Alive(); !waits && s.Eset {
					s.again() // perhaps the helper of ESET has ended, and everybody has to hear of it
				}
			}
		}
		b.Close()
	}
}

func (l *lent) done() { close(l.back) }

func (s *Service) uses(n int) (busy int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.busy += n
	return s.busy
}

// proves tries the test files at the start, every hour, and with new signatures. Until the first time nothing is checked.
func (s *Service) proves(ctx context.Context) {
	for first := true; ctx.Err() == nil; first = false {
		wrong := s.proof(ctx)
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		changed := first || wrong != s.wrong
		s.wrong = wrong
		again := wrong != "" || s.Eset && s.trouble(s.newest) != "" // nobody else notices that ESET has new virus data
		s.mu.Unlock()
		if first {
			close(s.proven)
		}
		if changed && s.Changed != nil {
			s.Changed()
		}
		next := proofEvery
		if again {
			next = min(proofEvery, 10*startAgain)
		}
		select {
		case <-s.prove:
		case <-time.After(next):
		case <-ctx.Done():
		}
	}
}

// proof says why it wasn't right. Empty: all is well.
func (s *Service) proof(ctx context.Context) (wrong string) {
	ctx, stop := context.WithTimeout(ctx, proofTime)
	defer stop()
	select {
	case <-s.prove: // this is the one
	default:
	}
	var l *lent
	select {
	case l = <-s.ready:
	case <-ctx.Done():
		if s.uses(0) > 0 { // large files are looked at, so it works. The next one is in an hour
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.wrong
		}
		log.Print("no box can be used, so nothing is checked")
		return scan.WhyProof
	}
	defer l.done()
	if s.Eset {
		if err := s.provesEset(l.Box); err != nil {
			log.Printf("ESET doesn't work here, so nothing counts as clean: %v", err)
			return scan.WhyEset
		}
	}
	for i, x := range samples() {
		v := scan.Not(scan.WhyError)
		if _, err := l.Write(x.Body); err == nil {
			v = look(l, uint64(len(x.Body)), func(left int) string {
				if left == scan.MaxTries {
					return x.Secret
				}
				return ""
			})
		}
		if v != x.Want {
			log.Printf("the proof is wrong, so nothing counts as clean: file %d is %v instead of %v", i, v, x.Want)
			if v == scan.Not(scan.WhyEset) {
				return scan.WhyEset
			}
			return scan.WhyProof
		}
		if l.Next() != nil {
			return scan.WhyProof
		}
	}
	return ""
}

func (s *Service) provesEset(b Box) error {
	x, ok := b.(*Both)
	if !ok {
		return errors.New("this box has none")
	}
	s.mu.Lock()
	version, virus := s.eset.Version, s.virus
	s.mu.Unlock()
	is, err := x.question(scan.EsetAsk{}) // first, because a new version has to find the test virus
	if err != nil {
		return err
	}
	now := time.Now()
	if is.Version == version && now.Sub(virus) < esetVirus {
		now = virus
	}
	if err := x.proves(now != virus); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eset, s.virus = is, now
	return nil
}

// look has the box look into its present file. ask gets a password from somewhere, and an empty one if there is none.
func look(b Box, size uint64, ask func(left int) string) scan.Verdict {
	secret := ""
	for left := scan.MaxTries; ; left-- {
		within, begun := scan.TimeFor(size)+30*time.Second, time.Now() // the box itself is faster
		v, asks, err := b.Look(secret, within)
		if err != nil {
			b.Close()
			if time.Since(begun) >= within {
				return scan.Not(scan.WhyTime)
			}
			return scan.Not(scan.WhyError)
		}
		if !asks || left == 0 {
			return v
		}
		if secret = ask(left); secret == "" {
			return v
		}
	}
}

// State is what stands in the report.
func (s *Service) State() (why string, made time.Time) {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.trouble(s.newest), s.older(s.newest.Made)
}

// Made is when ClamAV's signatures were made. That of State also knows ESET's virus data.
func (s *Service) Made() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.newest.Made
}

// Engines is what stands in the report: with ESET both.
func (s *Service) Engines() string {
	if !s.Eset {
		return s.Engine()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return scan.Engines(s.Engine(), cmp.Or(s.eset.Version, "?"))
}

// older is the older one of two dates: this one, and that of ESET if it was chosen. The caller holds s.mu.
func (s *Service) older(made time.Time) time.Time {
	if s.Eset && s.eset.Made.Before(made) {
		return s.eset.Made
	}
	return made
}

// trouble is why nothing counts as clean with these signatures. Empty: all is well. The caller holds s.mu.
func (s *Service) trouble(with Signatures) string {
	switch {
	case s.wrong == scan.WhyEset: // before it has said how old it is
		return s.wrong
	case scan.TooOld(s.older(with.Made), time.Now()):
		return scan.WhyOld
	}
	return s.wrong
}

// counts is what a verdict comes to. Nothing is remembered for another copy: a box that a file has taken over calls that file clean, too, so the
// same content is checked again there, in a box of its own.
func (s *Service) counts(v scan.Verdict, with Signatures) scan.Verdict {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v.Result != scan.Clean {
		return v
	}
	if why := s.trouble(with); why != "" {
		return scan.Not(why)
	}
	return v
}

var errOrder = errors.New("scanner: the app says something that doesn't belong here")
