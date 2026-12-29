// Package ctap talks to a security key directly, without the operating system's
// own dialog. It is used on the Mac. It knows only the five commands we need and
// has no code that could change a key: no setting of a PIN, no reset, nothing
// stored on the key.
package ctap

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Packets is the USB connection: reports of 64 bytes. Read returns nil without an
// error if nothing came in time.
type Packets interface {
	Write(packet []byte) error
	Read(timeout time.Duration) ([]byte, error)
	Close() error
}

const (
	packetSize = 64
	broadcast  = 0xffffffff

	cmdInit      = 0x06
	cmdCBOR      = 0x10
	cmdCancel    = 0x11
	cmdKeepalive = 0x3b
	cmdError     = 0x3f

	// maxMessage is the most CTAPHID can carry: 57 + 128*59 bytes.
	maxMessage = 7609

	// quiet is how long a key may say nothing. While it works or waits for a touch
	// it sends a sign of life every 100 ms.
	// After "cancel" it may go on working for as long, whatever it sends.
	quiet = 2 * time.Second
	tick  = 50 * time.Millisecond
)

var errChannel = errors.New("the key sent something unexpected")

// channel is one conversation with a key. Several programs may use the same key,
// so every packet carries a channel number, and packets of others are skipped.
type channel struct {
	p  Packets
	id uint32
}

func openChannel(p Packets) (*channel, error) {
	c := &channel{p, broadcast}
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	if err := c.send(cmdInit, nonce); err != nil {
		return nil, err
	}
	for end := time.Now().Add(quiet); time.Now().Before(end); {
		cmd, msg, err := c.receive(quiet)
		if err != nil {
			return nil, err
		}
		// Another program may open a channel at the same moment. The nonce tells us
		// which answer is ours.
		if cmd != cmdInit || len(msg) < 17 || !bytes.Equal(msg[:8], nonce) {
			continue
		}
		c.id = binary.BigEndian.Uint32(msg[8:])
		if c.id == 0 || c.id == broadcast {
			return nil, errChannel
		}
		return c, nil
	}
	return nil, errors.New("the key does not answer")
}

func (c *channel) send(cmd byte, msg []byte) error {
	if len(msg) > maxMessage {
		return errors.New("message is too long")
	}
	p := make([]byte, packetSize)
	binary.BigEndian.PutUint32(p, c.id)
	p[4] = cmd | 0x80
	binary.BigEndian.PutUint16(p[5:], uint16(len(msg)))
	n := copy(p[7:], msg)
	if err := c.p.Write(p); err != nil {
		return err
	}
	for seq := byte(0); n < len(msg); seq++ {
		p := make([]byte, packetSize) // new each time: old bytes must not leak
		binary.BigEndian.PutUint32(p, c.id)
		p[4] = seq
		n += copy(p[5:], msg[n:])
		if err := c.p.Write(p); err != nil {
			return err
		}
	}
	return nil
}

// packet returns the next packet of our channel.
func (c *channel) packet(end time.Time) ([]byte, error) {
	for {
		left := time.Until(end)
		if left <= 0 {
			return nil, nil
		}
		p, err := c.p.Read(left)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, nil
		}
		if len(p) != packetSize {
			return nil, errChannel
		}
		if binary.BigEndian.Uint32(p) == c.id {
			return p, nil
		}
	}
}

// receive reads one whole message. cmd is 0 if nothing came in time.
func (c *channel) receive(wait time.Duration) (cmd byte, msg []byte, err error) {
	p, err := c.packet(time.Now().Add(wait))
	if err != nil || p == nil {
		return 0, nil, err
	}
	if p[4]&0x80 == 0 {
		return 0, nil, errChannel
	}
	cmd = p[4] & 0x7f
	n := int(binary.BigEndian.Uint16(p[5:]))
	if n > maxMessage {
		return 0, nil, errChannel
	}
	msg = append(msg, p[7:min(packetSize, 7+n)]...)
	end := time.Now().Add(quiet)
	for seq := byte(0); len(msg) < n; seq++ {
		p, err := c.packet(end)
		if err != nil {
			return 0, nil, err
		}
		if p == nil || p[4] != seq {
			return 0, nil, errChannel
		}
		msg = append(msg, p[5:min(packetSize, 5+n-len(msg))]...)
	}
	return cmd, msg, nil
}

// call sends one CTAP2 command and waits for the answer. waiting is called once
// when the key starts to blink. If ctx ends, the key is told to stop, and call
// still waits a moment for its last answer, so that the next command finds it ready.
func (c *channel) call(ctx context.Context, msg []byte, waiting func()) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.send(cmdCBOR, msg); err != nil {
		return nil, err
	}
	var cancelled time.Time // zero: not yet
	last := time.Now()
	for {
		if ctx.Err() != nil && cancelled.IsZero() {
			cancelled = time.Now()
			if err := c.send(cmdCancel, nil); err != nil {
				return nil, err
			}
		}
		if !cancelled.IsZero() && time.Since(cancelled) > quiet {
			return nil, ctx.Err()
		}
		cmd, r, err := c.receive(tick)
		if err != nil {
			return nil, err
		}
		switch {
		case cmd == 0:
			if time.Since(last) > quiet {
				return nil, errors.New("the key stopped answering")
			}
			continue
		case cmd == cmdKeepalive:
			if len(r) == 1 && r[0] == 2 && waiting != nil {
				waiting()
				waiting = nil
			}
		case cmd == cmdError && len(r) == 1:
			return nil, fmt.Errorf("USB error %#02x of the key", r[0])
		case cmd == cmdCBOR && len(r) > 0:
			if !cancelled.IsZero() {
				// The touch may have come at the same moment. Whoever cancelled must
				// not get a signature all the same.
				clear(r)
				return nil, ctx.Err()
			}
			return r, nil
		default:
			return nil, errChannel
		}
		last = time.Now()
	}
}
