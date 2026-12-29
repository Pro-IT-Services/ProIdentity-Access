package softkey

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// HID is the USB side of the software key: 64-byte packets as CTAPHID defines them.
// It is written separately from the program's own USB code, so that a mistake in
// one of them shows.
type HID struct {
	key       *USB
	out       chan []byte
	Keepalive time.Duration
	// Mangle lets a test change or drop packets on their way to the computer.
	Mangle func([]byte) []byte

	mu      sync.Mutex
	nextCID uint32
	msg     []byte
	want    int
	seq     byte
	cmd     byte
	cancel  context.CancelFunc
	waiting bool
	closed  bool
	done    chan struct{}
}

func NewHID(k *USB) *HID {
	h := &HID{key: k, out: make(chan []byte, 256), nextCID: 0x01020304, Keepalive: 10 * time.Millisecond, done: make(chan struct{})}
	touch := k.cfg.Touch
	k.cfg.Touch = func(ctx context.Context) byte {
		h.setWaiting(true)
		defer h.setWaiting(false)
		if touch == nil {
			return ok
		}
		return touch(ctx)
	}
	return h
}

func (h *HID) setWaiting(v bool) { h.mu.Lock(); h.waiting = v; h.mu.Unlock() }

func (h *HID) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.closed {
		h.closed = true
		close(h.done)
		if h.cancel != nil {
			h.cancel()
		}
	}
	return nil
}

// Read returns nil without an error if nothing came in time.
func (h *HID) Read(timeout time.Duration) ([]byte, error) {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case p := <-h.out:
		return p, nil
	case <-h.done:
		return nil, errors.New("the key was pulled out")
	case <-t.C:
		return nil, nil
	}
}

func (h *HID) send(cid uint32, cmd byte, data []byte) {
	p := make([]byte, 64)
	binary.BigEndian.PutUint32(p, cid)
	p[4] = cmd | 0x80
	binary.BigEndian.PutUint16(p[5:], uint16(len(data)))
	n := copy(p[7:], data)
	h.emit(p)
	for seq := byte(0); n < len(data); seq++ {
		p := make([]byte, 64)
		binary.BigEndian.PutUint32(p, cid)
		p[4] = seq
		n += copy(p[5:], data[n:])
		h.emit(p)
	}
}

func (h *HID) emit(p []byte) {
	if h.Mangle != nil {
		if p = h.Mangle(p); p == nil {
			return
		}
	}
	select {
	case h.out <- p:
	case <-h.done:
	}
}

// Write takes one packet from the computer.
func (h *HID) Write(p []byte) error {
	if len(p) != 64 {
		return errors.New("packet must have 64 bytes")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return errors.New("the key was pulled out")
	}
	cid := binary.BigEndian.Uint32(p)
	if p[4]&0x80 != 0 {
		cmd := p[4] & 0x7f
		n := int(binary.BigEndian.Uint16(p[5:]))
		if cmd == 0x11 { // CANCEL has no answer of its own
			if h.cancel != nil {
				h.cancel()
			}
			return nil
		}
		if h.cancel != nil {
			h.send(cid, 0x3f, []byte{0x06}) // busy
			return nil
		}
		h.cmd, h.want, h.seq = cmd, n, 0
		h.msg = bytes.Clone(p[7:min(64, 7+n)])
	} else {
		if h.want == 0 || p[4] != h.seq {
			h.want = 0
			h.send(cid, 0x3f, []byte{0x04}) // wrong sequence
			return nil
		}
		h.seq++
		h.msg = append(h.msg, p[5:min(64, 5+h.want-len(h.msg))]...)
	}
	if len(h.msg) < h.want {
		return nil
	}
	h.want = 0
	h.run(cid, h.cmd, h.msg)
	return nil
}

func (h *HID) run(cid uint32, cmd byte, msg []byte) {
	switch cmd {
	case 0x06: // INIT
		if cid != 0xffffffff || len(msg) != 8 {
			h.send(cid, 0x3f, []byte{0x03})
			return
		}
		h.nextCID++
		r := append(bytes.Clone(msg), 0, 0, 0, 0)
		binary.BigEndian.PutUint32(r[8:], h.nextCID)
		h.send(cid, cmd, append(r, 2, 5, 7, 1, 0x04|0x08))
	case 0x10: // CBOR
		ctx, cancel := context.WithCancel(context.Background())
		h.cancel = cancel
		go func() {
			finished := make(chan []byte, 1)
			go func() { finished <- h.key.Handle(ctx, msg) }()
			tick := time.NewTicker(h.Keepalive)
			defer tick.Stop()
			for {
				select {
				case r := <-finished:
					h.mu.Lock()
					h.cancel = nil
					h.mu.Unlock()
					cancel()
					h.send(cid, cmd, r)
					return
				case <-tick.C:
					h.mu.Lock()
					s := byte(1)
					if h.waiting {
						s = 2
					}
					h.mu.Unlock()
					h.send(cid, 0x3b, []byte{s})
				}
			}
		}()
	default:
		h.send(cid, 0x3f, []byte{0x01})
	}
}

// WaitForCancel is a Touch function for a person who never touches the key.
func WaitForCancel(ctx context.Context) byte {
	<-ctx.Done()
	return Cancelled
}
