package dashboard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"wg-client/internal/managed"
)

// Store keeps, per signed-in account (server + username), the last dashboards
// reply so they can be shown offline, and which launch targets the person
// confirmed. It holds no secrets; it lives in the user's own app folder and is
// deleted when the person signs out.
type Store struct {
	dir string
	mu  sync.Mutex
}

// NewStore keeps its files in <dataDir>/dashboards.
func NewStore(dataDir string) *Store {
	return &Store{dir: filepath.Join(dataDir, "dashboards")}
}

// Cached is what is kept for one account.
type Cached struct {
	Reply     *managed.Dashboards `json:"reply,omitempty"`
	FetchedAt int64               `json:"fetched_at,omitempty"` // unix seconds
	// Confirmed launch targets: hashes of item id + target.
	Confirmed map[string]bool `json:"confirmed,omitempty"`
}

// accountKey names an account's file without putting the username in it.
func accountKey(serverURL, username string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimRight(serverURL, "/")) + "\n" + strings.ToLower(username)))
	return hex.EncodeToString(sum[:16])
}

func confirmKey(itemID, target string) string {
	sum := sha256.Sum256([]byte(itemID + "\n" + target))
	return hex.EncodeToString(sum[:])
}

func (s *Store) path(serverURL, username string) string {
	return filepath.Join(s.dir, accountKey(serverURL, username)+".json")
}

// Load returns the account's cached data (empty when there is none).
func (s *Store) Load(serverURL, username string) Cached {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked(serverURL, username)
}

func (s *Store) loadLocked(serverURL, username string) Cached {
	var c Cached
	if serverURL == "" || username == "" {
		return c
	}
	data, err := os.ReadFile(s.path(serverURL, username))
	if err != nil {
		return c
	}
	if json.Unmarshal(data, &c) != nil {
		return Cached{}
	}
	return c
}

func (s *Store) saveLocked(serverURL, username string, c Cached) error {
	if serverURL == "" || username == "" {
		return errors.New("no account")
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	path := s.path(serverURL, username)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SaveReply stores a fresh reply, keeping the confirmations.
func (s *Store) SaveReply(serverURL, username string, reply *managed.Dashboards) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.loadLocked(serverURL, username)
	c.Reply = reply
	c.FetchedAt = time.Now().Unix()
	return s.saveLocked(serverURL, username, c)
}

// IsConfirmed reports whether the person already confirmed opening target from
// item itemID.
func (s *Store) IsConfirmed(serverURL, username, itemID, target string) bool {
	return s.Load(serverURL, username).Confirmed[confirmKey(itemID, target)]
}

// Confirm remembers that the person confirmed opening target from item itemID.
func (s *Store) Confirm(serverURL, username, itemID, target string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.loadLocked(serverURL, username)
	if c.Confirmed == nil {
		c.Confirmed = map[string]bool{}
	}
	c.Confirmed[confirmKey(itemID, target)] = true
	return s.saveLocked(serverURL, username, c)
}

// Delete removes one account's data (sign-out).
func (s *Store) Delete(serverURL, username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if serverURL == "" || username == "" {
		return nil
	}
	err := os.Remove(s.path(serverURL, username))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// DeleteAll removes every account's data (this installation was revoked).
func (s *Store) DeleteAll() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return os.RemoveAll(s.dir)
}
