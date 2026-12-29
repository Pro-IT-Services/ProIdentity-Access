package link

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// Type says what a message or datagram is. The rest of the numbers is reserved: 01xx
// session, 02xx terminal and lists, 03xx files, 04xx RDP, VNC and web, 05xx screen, 07xx scan.
type Type uint16

const (
	Ping          Type = 0x0001
	Answer        Type = 0x0002
	StartDatagram Type = 0x0003 // test
	Result        Type = 0x0004
	End           Type = 0x0005

	// A terminal (package terminal).
	Start       Type = 0x0201
	LoginWanted Type = 0x0202
	Login       Type = 0x0203
	Ready       Type = 0x0204
	Input       Type = 0x0205
	Size        Type = 0x0206
	Output      Type = 0x0207
	Watched     Type = 0x0208

	// Copying files (package files).
	FilesLook    Type = 0x0301
	FilesFolder  Type = 0x0302
	FilesChange  Type = 0x0303
	FilesChanged Type = 0x0304
	FilesPut     Type = 0x0305
	FilesGet     Type = 0x0306
	FilesOffer   Type = 0x0307
	FilesGo      Type = 0x0308
	FilesFile    Type = 0x0309
	FilesHave    Type = 0x030a
	FilesData    Type = 0x030b
	FilesSent    Type = 0x030c
	FilesGot     Type = 0x030d
	FilesEnd     Type = 0x030e
	FilesChecked Type = 0x030f

	// The web page of a device without a program of ours (package reach).
	ReachConnect   Type = 0x0401
	ReachConnected Type = 0x0402
	ReachBytes     Type = 0x0403
	ReachTaken     Type = 0x0404
	ReachClosed    Type = 0x0405
	ReachOpened    Type = 0x0406
	ReachSame      Type = 0x0407
	ReachWhole     Type = 0x0408
	ReachSaved     Type = 0x0409
	ReachCopying   Type = 0x040a
	ReachFile      Type = 0x040b
	ReachChecked   Type = 0x040c

	// The screen of a device (package screen).
	ScreenShow    Type = 0x0501
	ScreenState   Type = 0x0502
	ScreenPicture Type = 0x0503
	ScreenSeen    Type = 0x0504
	ScreenInput   Type = 0x0505
	ScreenPaste   Type = 0x0506
	ScreenCopy    Type = 0x0507
	ScreenCopied  Type = 0x0508

	// Remote Desktop of the device itself (package reach).
	DesktopReady   Type = 0x0601
	DesktopCopy    Type = 0x0602
	DesktopChecked Type = 0x0603

	// Checking files for threats, between an app and a scanner (package scan).
	ScanBegin    Type = 0x0701
	ScanFile     Type = 0x0702
	ScanData     Type = 0x0703
	ScanSent     Type = 0x0704
	ScanState    Type = 0x0705
	ScanPassword Type = 0x0706
	ScanResults  Type = 0x0707
)

func (t Type) known() bool {
	return t >= Ping && t <= End || t >= Start && t <= Watched || t.Files() || t >= ReachConnect && t <= ReachChecked || t >= ScreenShow && t <= ScreenCopied ||
		t >= DesktopReady && t <= DesktopChecked || t >= ScanBegin && t <= ScanResults
}

// Files says whether a message belongs to package files.
func (t Type) Files() bool { return t >= FilesLook && t <= FilesChecked }

const (
	messagesLabel  = "EXPORTER-proidentity-access-messages-v1"
	datagramsLabel = "EXPORTER-proidentity-access-datagrams-v1"
	toServer       = "client to server"
	toClient       = "server to client"

	typeSize = 2
	// Type and body together. A datagram must fit through the outside tunnel too.
	maxMessage  = 1 << 20
	maxDatagram = 1143

	overhead = 8 + 16   // number and seal
	window   = 64 * 128 // datagrams that may arrive out of order; at 20 Mbit/s about 4 s
)

// Channel gives the messages and datagrams of this connection, encrypted with keys of their
// own: one for each kind and direction. It works only once, because a second pair would
// begin with number 1 again, under the same keys.
func (c *Conn) Channel() (*Messages, *Datagrams, error) {
	if c.taken.Swap(true) {
		return nil, nil, errors.New("link: the keys of this connection are already in use")
	}
	s := c.tls.ConnectionState()
	return c.channel(s.ExportKeyingMaterial)
}

func (c *Conn) channel(export func(label string, context []byte, length int) ([]byte, error)) (*Messages, *Datagrams, error) {
	send, receive := toServer, toClient
	if c.server {
		send, receive = receive, send
	}
	var a [4]cipher.AEAD
	for i, x := range [][2]string{{messagesLabel, send}, {messagesLabel, receive}, {datagramsLabel, send}, {datagramsLabel, receive}} {
		k, err := export(x[0], []byte(x[1]), 32)
		if err != nil {
			return nil, nil, err
		}
		b, err := aes.NewCipher(k)
		if err != nil {
			return nil, nil, err
		}
		if a[i], err = cipher.NewGCM(b); err != nil {
			return nil, nil, err
		}
	}
	return &Messages{c: c, send: a[0], receive: a[1]}, &Datagrams{c: c, send: a[2], receive: a[3]}, nil
}

func nonce(number uint64) []byte { return binary.BigEndian.AppendUint64(make([]byte, 4, 12), number) }

func contents(t Type, body []byte) []byte {
	return append(binary.BigEndian.AppendUint16(make([]byte, 0, typeSize+len(body)), uint16(t)), body...)
}

// Messages travel in the connection itself, one by one:
//
//	length of the rest (4) | number (8) | encrypted type (2) and body | seal (16)
type Messages struct {
	c              *Conn
	send, receive  cipher.AEAD
	limit          atomic.Int64
	mu             sync.Mutex
	sent, received uint64
}

// Limit is how long each message may take from the moment when it is its turn. So nobody who waits
// gives more time to the one before. Without it the deadlines of the connection count.
func (m *Messages) Limit(each time.Duration) { m.limit.Store(int64(each)) }

// Send may be called from several places at once.
func (m *Messages) Send(t Type, body []byte) error {
	if typeSize+len(body) > maxMessage {
		return errors.New("link: message too long")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if d := time.Duration(m.limit.Load()); d > 0 {
		if err := m.c.SetWriteDeadline(time.Now().Add(d)); err != nil {
			return err
		}
	}
	m.sent++
	b := binary.BigEndian.AppendUint32(nil, uint32(overhead+typeSize+len(body)))
	b = binary.BigEndian.AppendUint64(b, m.sent)
	_, err := m.c.Write(m.send.Seal(b, nonce(m.sent), contents(t, body), b))
	return err
}

// Receive waits for the next message. Every one must come, in order: a missing, repeated or
// changed one ends the connection, however late the right one is. For one reader only.
func (m *Messages) Receive() (_ Type, body []byte, err error) {
	defer func() {
		if err != nil {
			m.c.Close()
		}
	}()
	head := make([]byte, 4+8)
	if _, err := io.ReadFull(m.c, head); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(head)
	if size < overhead+typeSize || size > overhead+maxMessage {
		return 0, nil, errors.New("link: message with an impossible length")
	}
	if n := binary.BigEndian.Uint64(head[4:]); n != m.received+1 {
		return 0, nil, fmt.Errorf("link: message %d instead of %d", n, m.received+1)
	}
	b := make([]byte, size-8)
	if _, err := io.ReadFull(m.c, b); err != nil {
		return 0, nil, err
	}
	m.received++
	if b, err = m.receive.Open(b[:0], nonce(m.received), b, head); err != nil {
		return 0, nil, err
	}
	t := Type(binary.BigEndian.Uint16(b))
	if !t.known() {
		return 0, nil, fmt.Errorf("link: unknown type %04x", uint16(t))
	}
	return t, b[typeSize:], nil
}

// Datagrams travel beside the connection and may get lost. Whoever carries them can't open
// them.
//
//	number (8) | encrypted type (2) and body | seal (16)
type Datagrams struct {
	c             *Conn
	send, receive cipher.AEAD
	mu            sync.Mutex
	sent          uint64
	highest       uint64 // number received so far
	seen          [window / 64]uint64
}

// Seal makes the next datagram. A part that is sent again goes through Seal again, so it
// gets a new number.
func (d *Datagrams) Seal(t Type, body []byte) ([]byte, error) {
	if typeSize+len(body) > maxDatagram {
		return nil, errors.New("link: datagram too long")
	}
	if d.c.ended() {
		return nil, errEnded
	}
	d.mu.Lock()
	d.sent++
	n := d.sent
	d.mu.Unlock()
	b := binary.BigEndian.AppendUint64(nil, n)
	return d.send.Seal(b, nonce(n), contents(t, body), b), nil
}

// Open reads a datagram. An error means: drop it and go on, without an answer. Only an
// unknown type, which must have come from the other side itself, ends the connection.
func (d *Datagrams) Open(b []byte) (Type, []byte, error) {
	if len(b) < overhead+typeSize || len(b) > overhead+maxDatagram {
		return 0, nil, errors.New("link: datagram with an impossible length")
	}
	if d.c.ended() { // datagrams come beside the connection, but never outlive it
		return 0, nil, errEnded
	}
	n := binary.BigEndian.Uint64(b)
	p, err := d.receive.Open(nil, nonce(n), b[8:], b[:8])
	if err != nil {
		return 0, nil, err
	}
	if !d.first(n) {
		return 0, nil, errors.New("link: datagram came twice or too late")
	}
	t := Type(binary.BigEndian.Uint16(p))
	if !t.known() {
		d.c.Close()
		return 0, nil, fmt.Errorf("link: unknown type %04x", uint16(t))
	}
	return t, p[typeSize:], nil
}

// first notes a number and reports whether it is new. Numbers begin at 1.
func (d *Datagrams) first(n uint64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if n == 0 || d.highest >= window && n <= d.highest-window {
		return false
	}
	for ; d.highest < n; d.highest++ {
		if n-d.highest > window {
			d.highest = n - window // everything before is forgotten anyway
		}
		next := d.highest + 1
		d.seen[next/64%uint64(len(d.seen))] &^= 1 << (next % 64)
	}
	slot, bit := &d.seen[n/64%uint64(len(d.seen))], uint64(1)<<(n%64)
	if *slot&bit != 0 {
		return false
	}
	*slot |= bit
	return true
}
