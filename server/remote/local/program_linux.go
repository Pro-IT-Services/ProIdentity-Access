package local

import (
	"crypto/rand"
	"fmt"
	"time"

	"proidentity/remote/clock"
)

// now is replaced in tests, which can't wait for two minutes.
var now = clock.Now

const (
	tryEvery   = time.Second
	stateEvery = 10 * time.Second
	// alone is how long relay and tunnel go on without Control. It covers an update.
	alone = 2 * time.Minute
)

// Program is the side of relay and tunnel. All its functions are called one after the other.
type Program struct {
	Run   string // Control's run folder
	Build string

	Open   func() (fds []int, s []Socket) // the network sockets that Control has opened
	Handle func(m Message, fds []int) error
	State  func() Message
	Idle   func() // close everything and forget all keys

	// Changed makes it send its state at once, not only every ten seconds. May be nil.
	Changed <-chan struct{}
}

// Serve does what Control says until Control wants a new start. It tries to reach Control
// every second. If there is none for two minutes, it lets go of everything.
func (p *Program) Serve() error {
	start := rand.Text()
	last, idle, said := now(), true, ""
	for {
		if c, err := Dial(Path(p.Run)); err == nil {
			again, err := p.talk(c, start)
			c.Close()
			if again {
				return nil
			}
			if text := fmt.Sprint(err); text != said {
				fmt.Println("the connection to the server program has ended:", text)
				said = text
			}
			last, idle = now(), false
		}
		if !idle && now()-last > alone {
			fmt.Println("no server program for two minutes: everything is closed")
			p.Idle()
			idle = true
		}
		time.Sleep(tryEvery)
	}
}

type received struct {
	m   Message
	fds []int
	err error
}

func (p *Program) talk(c *Conn, start string) (again bool, err error) {
	fds, sockets := p.Open()
	if err := c.Send(Message{Do: "hello", Build: p.Build, Start: start, Sockets: sockets}, fds...); err != nil {
		return false, err
	}
	in, done := make(chan received), make(chan struct{})
	defer close(done)
	go func() {
		for {
			var r received
			r.m, r.fds, r.err = c.Receive()
			select {
			case in <- r:
			case <-done:
				CloseAll(r.fds)
				return
			}
			if r.err != nil {
				return
			}
		}
	}()
	t := time.NewTicker(stateEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
		case <-p.Changed:
		case r := <-in:
			switch {
			case r.err != nil:
				CloseAll(r.fds)
				return false, r.err
			case r.m.Do == "restart":
				CloseAll(r.fds)
				return true, nil
			case r.m.Do == "idle":
				p.Idle()
			default:
				if err := p.Handle(r.m, r.fds); err != nil {
					return false, err
				}
			}
		}
		m := p.State() // also after every message, so Control sees what has become of it
		m.Do = "state"
		if err := c.Send(m); err != nil {
			return false, err
		}
	}
}
