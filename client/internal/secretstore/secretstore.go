package secretstore

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"sync"
)

// ErrNotFound is returned when a named secret has not been stored yet.
var ErrNotFound = errors.New("secret not found")

const (
	ManagedToken           = "managed-token"
	ManagedClientPrivKey   = "managed-client-private-key"
	ManagedServerPublicKey = "managed-server-public-key"
	DaemonConfigKey        = "daemon-config-key"
)

// memory, if not nil, is used instead of the system's store.
var (
	memoryMu sync.Mutex
	memory   map[string][]byte
)

// UseMemory keeps secrets in memory from now on, starting with none. It's for
// tests: the macOS keychain and the Linux keyring have only one store per user, so
// a test would replace the real secrets of whoever runs it.
func UseMemory() {
	memoryMu.Lock()
	defer memoryMu.Unlock()
	memory = map[string][]byte{}
}

// inMemory calls use if secrets are kept in memory, and reports whether they are.
func inMemory(use func(map[string][]byte)) bool {
	memoryMu.Lock()
	defer memoryMu.Unlock()
	if memory == nil {
		return false
	}
	use(memory)
	return true
}

func Put(name string, value []byte) error {
	if inMemory(func(m map[string][]byte) { m[name] = bytes.Clone(value) }) {
		return nil
	}
	return put(name, value)
}

func Get(name string) (value []byte, err error) {
	if inMemory(func(m map[string][]byte) {
		stored, ok := m[name]
		if value = bytes.Clone(stored); !ok {
			err = ErrNotFound
		}
	}) {
		return value, err
	}
	return get(name)
}

func Delete(name string) error {
	if inMemory(func(m map[string][]byte) { delete(m, name) }) {
		return nil
	}
	return remove(name)
}

// Names lists what is stored for this user of the computer, also what nothing else
// tells of any more. On macOS a long secret comes with its parts, see keychain.
func Names() (list []string, err error) {
	if inMemory(func(m map[string][]byte) { list = slices.Collect(maps.Keys(m)) }) {
		return list, nil
	}
	return names()
}
