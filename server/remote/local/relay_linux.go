package local

import (
	"errors"
	"io"
	"path/filepath"

	"proidentity/remote/text"
)

// RelayFolder belongs to the relay: here it makes the socket on which the tunnel brings the
// connections of devices outside.
func RelayFolder(run string) string { return filepath.Join(run, "relay") }
func RelayPath(run string) string   { return filepath.Join(RelayFolder(run), "relay.sock") }

// WriteHeader says which device a connection belongs to. So the relay can refuse the
// certificate of one device that comes through the tunnel of another one.
func WriteHeader(w io.Writer, device text.ID) error {
	_, err := w.Write(append([]byte{1}, device[:]...))
	return err
}

func ReadHeader(r io.Reader) (device text.ID, err error) {
	var b [17]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return device, err
	}
	if b[0] != 1 {
		return device, errors.New("not a connection from the tunnel")
	}
	return text.ID(b[1:]), nil
}
