package approval

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"maps"
	"sync"
	"time"

	"proidentity/remote/clock"
	"proidentity/remote/text"
)

const life = 15 * time.Minute

var (
	ErrUsed    = errors.New("approval: the one-time value is unknown, was used or belongs to something else")
	ErrExpired = errors.New("approval: the one-time value has run out")
)

// OneTime remembers which one-time values are open, only in memory. So a restart, or a new
// OneTime after a restore, voids all of them. Its clock also runs while the computer sleeps.
type OneTime struct {
	mu   sync.Mutex
	open map[text.Random]waiting
}

type waiting struct {
	text  [32]byte
	until time.Duration
}

// running is replaced in tests, which can't sleep.
var running = clock.Now

// Open makes a new value and returns the text that build makes with it. The value is bound to
// this complete text, and with its label to the purpose. Nobody can bring a value along: with
// an old one an old signature would count again.
func (o *OneTime) Open[T text.Approval](build func(text.OneTimeValue) T) (T, error) {
	var none T
	var value text.OneTimeValue
	rand.Read(value.Random[:])
	v := build(value)
	b, err := text.Bytes(v)
	if err != nil {
		return none, err
	}
	if v.OneTime() != value.Random {
		return none, ErrUsed
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	now := running()
	maps.DeleteFunc(o.open, func(_ text.Random, w waiting) bool { return now >= w.until })
	if o.open == nil {
		o.open = map[text.Random]waiting{}
	}
	o.open[value.Random] = waiting{sha256.Sum256(b), now + life}
	return v, nil
}

// Use is called once the signature is checked, right before what v says is done. A value
// counts once, whoever signed and in whichever form.
func (o *OneTime) Use(v text.Approval) error {
	b, err := text.Bytes(v)
	if err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	w, ok := o.open[v.OneTime()]
	if !ok || w.text != sha256.Sum256(b) {
		return ErrUsed
	}
	delete(o.open, v.OneTime())
	if running() >= w.until {
		return ErrExpired
	}
	return nil
}
