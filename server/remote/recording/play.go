package recording

import (
	"bytes"
	"compress/flate"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Report says how far a recording is proven.
type Report struct {
	Ticket   text.TicketSession // who, on which device, from which computer. Without Keys only as the device says it
	Pieces   int
	Complete bool      // the signed end is there and nothing follows it
	Until    time.Time // end of the last proven piece
	Problem  string    // empty, or why it stopped before the end. English, for support
	Locked   bool      // nothing is damaged, but it is locked with another recordings key than this list's
}

var errLocked = errors.New("it is locked with another recordings key")

func (r *Report) String() string {
	switch {
	case r.Complete:
		return "complete, ends at " + r.Until.UTC().Format("15:04:05")
	case r.Pieces == 0:
		return "not proven: " + r.Problem
	}
	return fmt.Sprintf("incomplete: ends at %s (%s)", r.Until.UTC().Format("15:04:05"), r.Problem)
}

// Keys open a recording. Without them Play still checks everything that is signed.
type Keys struct {
	List    text.RecordingViewers
	Private hpke.PrivateKey // the recordings key (KeyOf)
	Half    text.Random     // from the server, for this one recording
	Server  papers.Server   // its working keys must have signed the ticket that names who has worked
}

// Play checks the pieces one by one and gives events only from pieces that are proven.
// device are the keys that the app remembers, never those that the server names. An error of
// each stops it.
func Play(in io.Reader, device text.KeyAgent, session text.ID, keys *Keys, each func(Event) error) *Report {
	r := &Report{}
	if err := r.play(in, device, session, keys, each); err != nil {
		r.Problem, r.Locked = err.Error(), err == errLocked
	}
	return r
}

func (r *Report) play(in io.Reader, device text.KeyAgent, session text.ID, keys *Keys, each func(Event) error) error {
	var previous *text.Hash
	var aead cipher.AEAD
	for n := uint64(0); ; n++ {
		b, err := ReadPiece(in)
		if err == io.EOF {
			return errors.New("the end is missing")
		}
		if err != nil {
			return fmt.Errorf("piece %d: %w", n, err)
		}
		// The signature first: nothing unproven is looked at any further.
		h, err := Head(device.Keys, b)
		if err != nil {
			return fmt.Errorf("piece %d: %w", n, err)
		}
		switch {
		case h.MainKey != device.MainKey || h.Session != session:
			return fmt.Errorf("piece %d belongs to another recording", n)
		case h.Number != n:
			return fmt.Errorf("piece %d is missing or in the wrong place: here is number %d", n, h.Number)
		case (h.Previous == nil) != (previous == nil) || previous != nil && *h.Previous != *previous:
			return fmt.Errorf("piece %d doesn't continue the one before", n)
		case (n == 0) != (h.Start != nil):
			return fmt.Errorf("piece %d has the wrong kind", n)
		}
		if h.Start != nil {
			if err := r.begin(h.Start, device, session, keys); err != nil {
				return err
			}
			if keys != nil {
				if aead, err = keys.open(h.Start, session); err != nil {
					return err
				}
			}
		}
		if aead != nil {
			_, contents, _ := split(b)
			plain, err := aead.Open(nil, nonce(n), contents, nil)
			if err == nil && !h.End { // there it has only the marks once more
				err = events(plain, each)
			}
			if err != nil {
				return fmt.Errorf("piece %d can't be read: %w", n, err)
			}
		}
		s, _, _ := split(b)
		sum := text.Hash(sha256.Sum256(s.Text))
		previous = &sum
		r.Pieces++
		r.Until = time.UnixMilli(int64(h.Time))
		if h.End {
			if _, err := ReadPiece(in); err != io.EOF {
				return errors.New("something follows the end")
			}
			r.Complete = true
			return nil
		}
	}
}

func (r *Report) begin(s *text.RecordingStart, device text.KeyAgent, session text.ID, of *Keys) error {
	t, err := text.Read[text.TicketSession](s.Ticket.Text)
	if of != nil {
		t, err = of.Server.TicketThen(s.Ticket)
	}
	if err != nil {
		return err
	}
	keys, err := text.Sum(device)
	if err != nil {
		return err
	}
	if t.Session != session || t.AgentKeys != keys {
		return errors.New("the ticket in it belongs to another session")
	}
	r.Ticket = t
	return nil
}

func (k *Keys) open(s *text.RecordingStart, session text.ID) (cipher.AEAD, error) {
	if hash, err := keyHash(k.List); err != nil || hash != s.Key {
		return nil, errLocked
	}
	b, err := lock.Open(k.Private, lockHalf(k.List, s.Key, session), s.Half, sha256.Sum256(s.Half))
	if err != nil || len(b) != len(text.Random{}) {
		return nil, errors.New("the viewer's half of the key can't be opened")
	}
	aead, check, err := contentKey(text.Random(b), k.Half, session)
	if err != nil || check != s.Check {
		return nil, errors.New("the server's half of the key doesn't belong to this recording")
	}
	return aead, nil
}

// events unpacks a piece. The size is bounded, because a hacked device could send a piece
// that unpacks to gigabytes.
func events(z []byte, each func(Event) error) error {
	const most = 2 * PieceSize
	b, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(z)), most+1))
	if err != nil {
		return err
	}
	if len(b) > most {
		return errors.New("unpacks to more than allowed")
	}
	for len(b) > 0 {
		kind := b[0]
		ms, n := binary.Uvarint(b[1:])
		if n <= 0 {
			return errDamaged
		}
		b = b[1+n:]
		size, n := binary.Uvarint(b)
		if n <= 0 || size > uint64(len(b)-n) {
			return errDamaged
		}
		if err := each(Event{time.Duration(ms) * time.Millisecond, kind, b[n : n+int(size)]}); err != nil {
			return err
		}
		b = b[n+int(size):]
	}
	return nil
}
