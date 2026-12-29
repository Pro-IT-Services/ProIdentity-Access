package remote

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/relsig"
	"proidentity/remote/text"
	"proidentity/remote/update"
)

// memory is remote.json in the app's data folder: for each server its main key, the newest access
// list, and every device that somebody has ever confirmed. The key of a server is the address as
// the person signed in with, never a value that the server sends. Signing out, a revoked device
// and another server leave it alone.
type memory struct {
	folder string
	mu     sync.Mutex
}

type knownServer struct {
	ServerID text.ID      `json:"server_id"`
	MainKey  text.Pair    `json:"main_key"`
	Papers   uint64       `json:"papers"` // the highest number of a list of working keys
	Access   *access.List `json:"access,omitempty"`
	// Confirmed has all devices of all steps, also those that are gone, for their recordings. By
	// keys hash: when the device has signed the newest list of its sessions that this app has
	// seen. Lists has the numbers of those. So the server can't show an older one, to hide that a recording is missing.
	Confirmed map[string]uint64 `json:"confirmed,omitempty"`
	Lists     map[string]uint64 `json:"lists,omitempty"`
	// Registered has the codes of the security keys that this app has registered, by user ID and in
	// that order. Only these are their owner's to read out.
	Registered map[string][]string `json:"registered,omitempty"`
	// Told is by user ID what everybody who has signed in here has to know. So nobody sees what was for somebody else, or
	// has seen something for him. NoList is since when the server doesn't show the list of sessions of a device, by keys hash.
	Told   map[string]*told `json:"told,omitempty"`
	NoList map[string]int64 `json:"no_list,omitempty"`
	// Eset has the scanners that have had ESET beside ClamAV, by keys hash. So nobody takes it away unseen.
	Eset map[string]bool `json:"eset,omitempty"`
	// Apart is by keys hash which devices know another list of who may do what than this app. Steps has the hashes of the steps
	// that have led to Access, by their numbers.
	Apart map[string]differs `json:"apart,omitempty"`
	Steps map[uint64]string  `json:"steps,omitempty"`
	// Late is by keys hash which devices don't have the newest version of the agent. AddressAt is the number of the list since which
	// the devices ask somewhere else.
	Late      map[string]update.Late `json:"late,omitempty"`
	AddressAt uint64                 `json:"address_at,omitempty"`
	// Installers has the secrets that this app has put into installers (papers.WithSecret), by the installer's ID.
	Installers map[string]ownInstaller `json:"installers,omitempty"`
	// Computers has by user ID the names of the secrets with which this computer confirms for people without a security key (codes.go).
	Computers map[string][]string `json:"computers,omitempty"`
	// Recovery is where the recovery file lies, as long as that is on this computer.
	Recovery string `json:"recovery,omitempty"`
}

// ownInstaller is an installer as this app has given it out. It proves something until it ends, by this app's clock. The server never hears of the
// secret.
type ownInstaller struct {
	Secret    text.ID `json:"secret"`
	Group     text.ID `json:"group"`
	Computers int     `json:"computers"`
	Until     int64   `json:"until"`
}

func (i ownInstaller) runs() bool { return clockNow().Unix() < i.Until }

// differs is what was seen of such a device first.
type differs struct {
	List   uint64 `json:"list"`           // the higher one of both numbers: whoever is behind has to get there
	Step   string `json:"step,omitempty"` // if that is the device's: the hash of its step
	Since  int64  `json:"since"`          // when this app has seen it first, by its own clock
	Number uint64 `json:"number"`         // of the device's newest list of sessions that was looked at
}

// told is what one person has to know, until 90 days after it was seen.
type told struct {
	Alerts []Alert `json:"alerts,omitempty"`
	Last   int64   `json:"last,omitempty"`  // number of the last one from the server
	Asked  int64   `json:"asked,omitempty"` // when this person's app has first asked for them
	// Advised: the app has said that two people are better than one admin, and this person stays with one.
	Advised bool `json:"advised,omitempty"`
}

// person is what somebody has to know. Before anything was told it is empty.
func (k *knownServer) person(id string) *told {
	if k.Told == nil {
		k.Told = map[string]*told{}
	}
	if k.Told[id] == nil {
		k.Told[id] = &told{}
	}
	return k.Told[id]
}

// newServer is one that this app has set up. It counts as soon as the server shows this main key
// as its own: then somebody has typed the code there.
type newServer struct {
	knownServer
	Code string `json:"code"`
}

type memoryFile struct {
	Servers map[string]*knownServer `json:"servers"`
	New     map[string]*newServer   `json:"new,omitempty"`
	// Agent is the newest release of the agent that this app has ever checked itself, on whatever server.
	Agent *papers.Released `json:"agent,omitempty"`
}

func (m *memory) path() string { return filepath.Join(m.folder, "remote.json") }

// read fails if the file is broken. Taking that for an empty one would let a hacked server
// start anew.
func (m *memory) read() (f memoryFile, err error) {
	b, err := os.ReadFile(m.path())
	if errors.Is(err, os.ErrNotExist) {
		b, err = []byte("{}"), nil
	}
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	if err != nil {
		return f, problem(codeMemory, err)
	}
	if f.Servers == nil {
		f.Servers = map[string]*knownServer{}
	}
	if f.New == nil {
		f.New = map[string]*newServer{}
	}
	return f, nil
}

func (m *memory) change(f func(*memoryFile) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	file, err := m.read()
	if err != nil {
		return err
	}
	if err := f(&file); err != nil {
		return err
	}
	b, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return problem(codeMemory, err)
	}
	next := m.path() + ".new" // so that a full disk or a crash doesn't leave half a file
	if err = os.MkdirAll(m.folder, 0o700); err == nil {
		err = write(next, b)
	}
	if err == nil {
		err = os.Rename(next, m.path())
	}
	if err != nil {
		return problem(codeMemory, err)
	}
	return nil
}

// flush is watched in a test, which can't cut the power.
var flush = (*os.File).Sync

// write puts a file on the disk itself. Otherwise it could be empty after a power cut, although it
// has the right name already.
func write(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, flush(f), f.Close())
}

// server returns nil if this one isn't known yet.
func (m *memory) server(address string) (*knownServer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, err := m.read()
	return f.Servers[address], err
}

func (m *memory) addServer(address string, k knownServer) error {
	return m.change(func(f *memoryFile) error {
		if f.Servers[address] != nil {
			return problem(codeOther, errors.New("this address is known already"))
		}
		f.Servers[address] = &k
		delete(f.New, address)
		return nil
	})
}

// setUp remembers a server that this app is setting up. Another try replaces it.
func (m *memory) setUp(address string, n newServer) error {
	return m.change(func(f *memoryFile) error {
		if f.Servers[address] != nil {
			return problem(codeOther, errors.New("this address is known already"))
		}
		f.New[address] = &n
		return nil
	})
}

func (m *memory) setting(address string) (*newServer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, err := m.read()
	return f.New[address], err
}

// isOn takes over what this app has set up, once the server shows exactly this main key. With
// another one somebody else was faster, and the person compares the code as for any server.
func (m *memory) isOn(address string, id text.ID, mainKey text.Pair) (known *knownServer, err error) {
	err = m.change(func(f *memoryFile) error {
		if n := f.New[address]; n != nil && f.Servers[address] == nil && n.ServerID == id && n.MainKey == mainKey {
			known = &n.knownServer
			f.Servers[address] = known
			delete(f.New, address)
		}
		return nil
	})
	return known, err
}

// newerList refuses a list of working keys that is older than one that was seen before.
func (m *memory) newerList(address string, number uint64) error {
	return m.change(func(f *memoryFile) error {
		s := f.Servers[address]
		if s == nil {
			return problem(codeUnknown, nil)
		}
		if number < s.Papers {
			return problem(codeOther, fmt.Errorf("the server shows its list of working keys number %d, but number %d is known", number, s.Papers))
		}
		s.Papers = number
		return nil
	})
}

// newerAccess keeps the newest access list, the hashes of the steps to it, every device in them, and what people have to know of them, by user ID.
func (m *memory) newerAccess(address string, l access.List, steps map[uint64]string, devices []text.AccessDeviceHash, alerts map[string][]Alert) error {
	return m.change(func(f *memoryFile) error {
		s := f.Servers[address]
		if s == nil {
			return problem(codeUnknown, nil)
		}
		if s.Access == nil || s.Access.Number < l.Number { // two calls may have loaded the same steps
			if before := s.Access; l.Settings.Address != nil && (before == nil || before.Settings.Address == nil || *before.Settings.Address != *l.Settings.Address) {
				s.AddressAt = l.Number
			}
			s.Access = &l
		}
		if s.Confirmed == nil {
			s.Confirmed = map[string]uint64{}
		}
		if s.Steps == nil {
			s.Steps = map[uint64]string{}
		}
		maps.Copy(s.Steps, steps)
		for _, d := range devices {
			s.Confirmed[keysName(d.Keys)] = s.Confirmed[keysName(d.Keys)]
		}
		for id, list := range alerts {
			if _, in := l.Person(id); in || s.Told[id] != nil { // who it is, says the server
				s.person(id).tell(list)
			}
		}
		return nil
	})
}

// agent is that release as it was signed.
func (m *memory) agent() (*papers.Released, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, err := m.read()
	return f.Agent, err
}

// newestAgent gives the newest release that this app has ever checked. shown is another one, which it remembers if it is newer. What isn't
// signed by us counts for nothing.
func (m *memory) newestAgent(shown *papers.Released) (newest *relsig.AgentRelease, err error) {
	check := func(x *papers.Released) *relsig.AgentRelease {
		if x == nil {
			return nil
		}
		r, _ := releaseKeys().CheckAgent(x.Release, string(x.Signatures))
		return r
	}
	m.mu.Lock()
	f, err := m.read()
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	newest = check(f.Agent)
	r := check(shown)
	if r == nil || newest != nil && !relsig.Newer(r.Version, newest.Version) {
		return newest, nil
	}
	return r, m.change(func(f *memoryFile) error { f.Agent = shown; return nil })
}

func (m *memory) registered(address, person, code string) error {
	return m.change(func(f *memoryFile) error {
		s := f.Servers[address]
		if s == nil {
			return problem(codeUnknown, nil)
		}
		if s.Registered == nil {
			s.Registered = map[string][]string{}
		}
		s.Registered[person] = append(s.Registered[person], code)
		return nil
	})
}

// secretFor gives the secret of an installer, and makes it the first time.
func (m *memory) secretFor(address string, i papers.Installer) (secret text.ID, err error) {
	if k, err := m.server(address); err != nil {
		return secret, err
	} else if k != nil {
		if o, ok := k.Installers[i.ID.String()]; ok && o.runs() {
			return o.Secret, nil
		}
	}
	secret = papers.NewID()
	return secret, m.change(func(f *memoryFile) error {
		s := f.Servers[address]
		if s == nil {
			return problem(codeUnknown, nil)
		}
		maps.DeleteFunc(s.Installers, func(_ string, o ownInstaller) bool { return !o.runs() })
		if s.Installers == nil {
			s.Installers = map[string]ownInstaller{}
		}
		s.Installers[i.ID.String()] = ownInstaller{secret, i.Group, i.Computers, min(i.Until, clockNow().Add(papers.LongestDays*24*time.Hour).Unix())}
		return nil
	})
}

// forgetInstaller: from now on nothing that comes with it is proven.
func (m *memory) forgetInstaller(address, id string) error {
	return m.change(func(f *memoryFile) error {
		if s := f.Servers[address]; s != nil {
			delete(s.Installers, id)
		}
		return nil
	})
}

func keysName(h text.Hash) string { return fmt.Sprintf("%x", h) }

// seen notes a device's list of its sessions, if it is the newest one.
func (k *knownServer) seen(device string, l text.RecordingSessions) {
	if _, ok := k.Confirmed[device]; !ok || l.Number <= k.Lists[device] {
		return
	}
	if k.Lists == nil {
		k.Lists = map[string]uint64{}
	}
	k.Confirmed[device], k.Lists[device] = l.Made, l.Number
}

// sessionsSeen notes the devices' lists of sessions, by keys hash.
func (m *memory) sessionsSeen(address string, lists map[string]text.RecordingSessions) error {
	if len(lists) == 0 {
		return nil
	}
	return m.change(func(f *memoryFile) error {
		if s := f.Servers[address]; s != nil {
			for name, l := range lists {
				s.seen(name, l)
			}
		}
		return nil
	})
}
