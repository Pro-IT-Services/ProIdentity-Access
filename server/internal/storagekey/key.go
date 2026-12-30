// Package storagekey encrypts the secrets in the database with a key that lies
// in a file outside it. A stolen database, or a stolen backup of it, then gives
// nobody these secrets. docs/storage-key.md says what is encrypted and what
// isn't.
package storagekey

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const keySize = 32 // AES-256

// mark starts every encrypted value. No readable value from before has it: 2FA
// secrets and keys are base32 or base64, which have no ":", and ProIdentity's API
// keys start with "pi_". The keys of personal profiles are any 32 bytes, and an
// encrypted value is always longer (see minSealed).
const mark = "enc:v1:"

// minSealed is the length of an encrypted empty value: nonce and tag.
var minSealed = len(mark) + base64.StdEncoding.EncodedLen(12+16)

var (
	// ErrReadable: a readable value stands where this server only writes
	// encrypted ones. Someone else put it there, so it is refused.
	ErrReadable = errors.New("isn't encrypted, so this server didn't write it")
	// ErrDamaged: changed, moved from another place, or from another key.
	ErrDamaged = errors.New("can't be opened with the storage key")

	errNoKey = errors.New("there is no storage key")
)

// Key is the storage key. Its methods work on one value of the database, named
// by its column and row.
type Key struct {
	// A function, because printing one never shows what it returns. Format alone
	// doesn't help where a Key is a private part of what is printed.
	secret func() []byte
	// inUse keeps the key's folder locked, and server has a lock in the database,
	// so that no command changes the database under a running server.
	inUse  *os.File
	server *presence
}

func newKey() Key {
	secret := make([]byte, keySize)
	_, _ = rand.Read(secret) // never fails: the program would end
	return keyOf(secret)
}

// ForTests is a key that no file and no database knows.
func ForTests() *Key { k := newKey(); return &k }

func keyOf(secret []byte) Key { return Key{secret: func() []byte { return secret }} }

func (k Key) equal(other Key) bool { return bytes.Equal(k.secret(), other.secret()) }

// Format keeps the key out of logs and errors, whatever it is printed with.
func (k Key) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "[storage key]") }

// Close gives the key's folder and the database free for the storage-key commands.
func (k *Key) Close() {
	if k == nil {
		return
	}
	if k.server != nil {
		k.server.close()
	}
	if k.inUse != nil {
		k.inUse.Close()
		k.inUse = nil
	}
}

// Gone tells the server that it has to end: a command has changed the database
// under it. The key doesn't encrypt or open anything from then on. Started again,
// the server sees what is right now.
func (k *Key) Gone() <-chan error { return k.server.gone }

// Seal encrypts a value for its place in the database.
func (k *Key) Seal(c Column, row string, value []byte) (string, error) {
	aead, err := k.aead(c)
	if err != nil {
		return "", err
	}
	return mark + base64.StdEncoding.EncodeToString(aead.Seal(nil, nil, value, place(c, row))), nil
}

// Open decrypts what Seal made for the same place. It refuses everything else,
// also a readable value.
func (k *Key) Open(c Column, row, stored string) ([]byte, error) {
	aead, err := k.aead(c)
	if err != nil {
		return nil, err
	}
	if !sealed(stored) {
		return nil, fmt.Errorf("%s %w", c.of(row), ErrReadable)
	}
	raw, err := base64.StdEncoding.DecodeString(stored[len(mark):])
	if err == nil {
		raw, err = aead.Open(nil, nil, raw, place(c, row))
	}
	if err != nil {
		return nil, fmt.Errorf("%s %w", c.of(row), ErrDamaged)
	}
	return raw, nil
}

// aead uses a key of its own for each purpose, and a random nonce per value.
func (k *Key) aead(c Column) (cipher.AEAD, error) {
	if k == nil || k.secret == nil {
		return nil, errNoKey
	}
	if k.server != nil && k.server.over.Load() {
		return nil, errGone
	}
	sub, err := hkdf.Key(sha256.New, k.secret(), nil, "proidentity-storage-v1/"+c.purpose, keySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(sub)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// place binds a value to where it stands, so that it doesn't open anywhere else.
// Every part has its length, or two places could give the same bytes.
func place(c Column, row string) []byte {
	var b []byte
	for _, part := range []string{"proidentity-storage-v1", c.purpose, c.table, c.name, row} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(part)))
		b = append(b, part...)
	}
	return b
}

// sealed reports whether a stored value is an encrypted one.
func sealed(stored string) bool {
	return len(stored) >= minSealed && strings.HasPrefix(stored, mark)
}
