package ipc

import (
	"log"
	"net"
	"sync"
	"time"
)

const (
	// maxQueued is how many bytes may wait for one client. Thousands of events
	// fit, so only a program that has stopped reading gets there.
	maxQueued = 4 << 20
	// writeChunk is written at a time, so that a slow reader shows progress.
	writeChunk = 16 << 10
)

// writeStall is how long a client may take to accept one chunk (a variable for
// tests).
var writeStall = time.Minute

// client is one connection. All it's sent goes through its own queue and a
// single writer, so messages keep their order and a program that stops reading
// holds up nobody but itself.
type client struct {
	conn      net.Conn
	principal Principal

	mu    sync.Mutex
	queue [][]byte
	size  int // bytes in queue

	wake      chan struct{} // the queue has something in it
	closed    chan struct{}
	closeOnce sync.Once
}

func newClient(conn net.Conn, principal Principal) *client {
	c := &client{conn: conn, principal: principal, wake: make(chan struct{}, 1), closed: make(chan struct{})}
	go c.writeLoop()
	return c
}

// send queues data and never waits. A client that has too much waiting is
// disconnected rather than sent an incomplete picture; the app connects again.
func (c *client) send(data []byte) {
	c.mu.Lock()
	full := c.size > 0 && c.size+len(data) > maxQueued
	if !full {
		c.queue = append(c.queue, data)
		c.size += len(data)
	}
	c.mu.Unlock()
	if full {
		c.drop("it doesn't read what it's sent")
		return
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *client) next() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.queue) == 0 {
		return nil
	}
	data := c.queue[0]
	c.queue[0] = nil
	c.queue = c.queue[1:]
	c.size -= len(data)
	return data
}

func (c *client) writeLoop() {
	for {
		data := c.next()
		if data == nil {
			select {
			case <-c.wake:
				continue
			case <-c.closed:
				return
			}
		}
		for len(data) > 0 {
			n := min(len(data), writeChunk)
			_ = c.conn.SetWriteDeadline(time.Now().Add(writeStall))
			if _, err := c.conn.Write(data[:n]); err != nil {
				// Part of a message may have been sent: this connection is over.
				c.drop(err.Error())
				return
			}
			data = data[n:]
		}
	}
}

// drop disconnects the client without waiting for that.
func (c *client) drop(reason string) {
	select {
	case <-c.closed:
		return
	default:
	}
	log.Printf("ipc: disconnecting a client of %s: %s", c.principal.Username, reason)
	go c.close()
}

func (c *client) close() {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.conn.Close()
	})
}
