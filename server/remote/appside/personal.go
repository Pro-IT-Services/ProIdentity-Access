package appside

import (
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// NewSalt is for the touch that locks something, right after a key was registered.
func NewSalt() (random text.Random, salt text.Hash, err error) {
	rand.Read(random[:])
	salt, err = approval.Salt(random)
	return random, salt, err
}

// SaltOf is what the security key needs to open this. keys are the person's own.
func SaltOf(l papers.Locked) (salt text.Hash, err error) {
	if len(l.Salt) != len(text.Random{}) {
		return salt, errDamaged
	}
	return approval.Salt(text.Random(l.Salt))
}

var errDamaged = errors.New("appside: what is locked for this security key is damaged")

// LockPersonal locks a person's own private key with the recording secret of one security key.
func LockPersonal(private hpke.PrivateKey, key text.Hash, random text.Random, secret []byte) (papers.Locked, error) {
	b, err := private.Bytes()
	if err != nil {
		return papers.Locked{}, err
	}
	if len(secret) != 32 {
		return papers.Locked{}, errors.New("appside: the security key gave no secret")
	}
	k, err := approval.LockKey([32]byte(secret), key)
	if err != nil {
		return papers.Locked{}, err
	}
	x, err := box(k)
	if err != nil {
		return papers.Locked{}, err
	}
	return papers.Locked{Key: key[:], Salt: random[:], Box: x.Seal(nil, nil, b, nil)}, nil
}

// OpenPersonal opens it again. public is the person's own key as the access list names it, so the
// server can't put another one in its place.
func OpenPersonal(l papers.Locked, secret []byte, public text.HPKEKey) (hpke.PrivateKey, error) {
	if len(secret) != 32 || len(l.Key) != len(text.Hash{}) {
		return nil, errDamaged
	}
	k, err := approval.LockKey([32]byte(secret), text.Hash(l.Key))
	if err != nil {
		return nil, err
	}
	x, err := box(k)
	if err != nil {
		return nil, err
	}
	b, err := x.Open(nil, nil, l.Box, nil)
	if err != nil {
		return nil, errDamaged
	}
	private, err := lock.ParseKey(b)
	if err != nil || lock.Public(private) != public {
		return nil, errDamaged
	}
	return private, nil
}

// LockRecordings locks the recordings key for a person who may see them by the access list.
func LockRecordings(l access.List, person text.AccessPerson, recordings hpke.PrivateKey) ([]byte, error) {
	if person.HPKE == nil || lock.Public(recordings) != l.Settings.Recordings {
		return nil, errors.New("appside: this isn't the recordings key, or the person has no key to lock it for")
	}
	return seal(l, *person.HPKE, personal(l, person), recordings)
}

// OpenRecordings gives the key for recording.Keys. private is the person's own.
func OpenRecordings(l access.List, person text.AccessPerson, private hpke.PrivateKey, locked []byte) (hpke.PrivateKey, error) {
	if person.HPKE == nil {
		return nil, errors.New("appside: this person sees no recordings")
	}
	return open(l, private, personal(l, person), l.Settings.Recordings, locked)
}

func personal(l access.List, p text.AccessPerson) text.KeyPersonal {
	return text.KeyPersonal{MainKey: l.MainKey, Person: p.ID, HPKE: *p.HPKE}
}

// lockKey says for whom a recordings key is locked, and which one it is.
func lockKey(l access.List, to text.Labeled, key text.HPKEKey) (what text.LockRecordingsKey, err error) {
	who, e1 := text.Sum(to)
	item, e2 := text.Sum(text.KeyRecordings{MainKey: l.MainKey, HPKE: key})
	what.LockFor = text.LockFor{Server: l.Server, Recipient: who, Item: fmt.Sprintf("%x", item)}
	return what, errors.Join(e1, e2)
}

func seal(l access.List, to text.HPKEKey, who text.Labeled, key hpke.PrivateKey) ([]byte, error) {
	what, e1 := lockKey(l, who, lock.Public(key))
	b, e2 := key.Bytes()
	if err := errors.Join(e1, e2); err != nil {
		return nil, err
	}
	return lock.Seal(to, what, b)
}

func open(l access.List, private hpke.PrivateKey, who text.Labeled, public text.HPKEKey, box []byte) (hpke.PrivateKey, error) {
	what, err := lockKey(l, who, public)
	if err != nil {
		return nil, err
	}
	b, err := lock.Open(private, what, box, sha256.Sum256(box))
	if err != nil {
		return nil, err
	}
	k, err := lock.ParseKey(b)
	if err == nil && lock.Public(k) != public {
		err = errors.New("appside: another recordings key than the one it was locked as")
	}
	return k, err
}

// NewRecordingsKey puts a new recordings key into the change c. It belongs into every change that takes the right to
// recordings from somebody, and is due if access.List.OldKey says so. One touch is enough: it signs c and opens the
// keys of before (AllRecordings). Then locks puts into n what belongs beside c: the new key for everybody who sees recordings after
// it and for the recovery file, and those keys for the new one. If somebody has locked something else in the place of the present key, it
// goes on without that one. Otherwise he couldn't be taken out.
func NewRecordingsKey(l access.List, c *text.ApprovalAccess) (locks func(before []Key, n *papers.NewStep) error, err error) {
	key, err := lock.NewKey()
	if err != nil {
		return nil, err
	}
	s := *l.With(*c).Settings
	s.Recordings = lock.Public(key)
	c.Settings = &s
	after := l.With(*c)
	return func(before []Key, n *papers.NewStep) (err error) {
		if n.Older, err = LockOlder(after, before); err != nil {
			return err
		}
		if n.Recovery, err = LockRecovery(after, key); err != nil {
			return err
		}
		n.Recordings = map[string]papers.Bytes{}
		for _, p := range after.People {
			if p.Recordings {
				if n.Recordings[p.ID], err = LockRecordings(after, p, key); err != nil {
					return err
				}
			}
		}
		return nil
	}, nil
}

// Key is a recordings key that opens: a recording is locked for exactly one (recording.Keys).
type Key struct {
	Viewers text.RecordingViewers
	Private hpke.PrivateKey
	hangs   bool // on one after it. Otherwise it only opens as it was locked while it was the present one
}

// AllRecordings gives all recordings keys that open for a person, the newest first: the present one, those that hang on it, and those
// that open as they were locked for this person then. private is the person's own.
func AllRecordings(l access.List, person text.AccessPerson, private hpke.PrivateKey, a papers.Access) []Key {
	if person.HPKE == nil {
		return nil
	}
	return all(l, personal(l, person), private, a.Recordings, a.Older, func(o papers.OlderKey) papers.Bytes { return o.Mine })
}

// AllRecovery is the same for whoever has the recovery file and its code.
func AllRecovery(l access.List, m MainKey, a papers.Access) ([]Key, error) {
	private, err := m.Recovery()
	if err != nil {
		return nil, err
	}
	return all(l, text.KeyRecovery{MainKey: l.MainKey, HPKE: lock.Public(private)}, private, a.Recovery, a.Older, func(o papers.OlderKey) papers.Bytes { return o.Recovery }), nil
}

func all(l access.List, who text.Labeled, private hpke.PrivateKey, present []byte, older []papers.OlderKey, own func(papers.OlderKey) papers.Bytes) (keys []Key) {
	add := func(k hpke.PrivateKey, hangs bool) {
		v := l.ForRecording()
		v.Key = lock.Public(k)
		keys = append(keys, Key{v, k, hangs})
	}
	if k, err := open(l, private, who, l.Settings.Recordings, present); err == nil {
		add(k, false)
	}
	for _, o := range slices.Backward(older) {
		if len(o.Key) != len(text.HPKEKey{}) || slices.ContainsFunc(keys, func(k Key) bool { return k.Viewers.Key == text.HPKEKey(o.Key) }) {
			continue
		}
		k, err := open(l, private, who, text.HPKEKey(o.Key), own(o))
		hangs := false
		for _, after := range keys {
			if x, e := open(l, after.Private, text.KeyRecordings{MainKey: l.MainKey, HPKE: after.Viewers.Key}, text.HPKEKey(o.Key), o.Box); e == nil {
				k, err, hangs = x, nil, true
			}
		}
		if err == nil {
			add(k, hangs)
		}
	}
	return keys
}

// LockOlder locks those of these keys that hang on no other one for the recordings key of the list. So everybody who gets that
// one opens all of them.
func LockOlder(l access.List, keys []Key) (list []papers.OlderKey, err error) {
	for _, k := range keys {
		if k.hangs || k.Viewers.Key == l.Settings.Recordings {
			continue
		}
		box, err := seal(l, l.Settings.Recordings, text.KeyRecordings{MainKey: l.MainKey, HPKE: l.Settings.Recordings}, k.Private)
		if err != nil {
			return nil, err
		}
		list = append(list, papers.OlderKey{Key: k.Viewers.Key[:], Box: box})
	}
	return list, nil
}

// LockRecovery locks the recordings key for the recovery file, whose public half stands in the list.
func LockRecovery(l access.List, recordings hpke.PrivateKey) ([]byte, error) {
	if lock.Public(recordings) != l.Settings.Recordings {
		return nil, errors.New("appside: this isn't the recordings key")
	}
	return seal(l, l.Settings.Recovery, text.KeyRecovery{MainKey: l.MainKey, HPKE: l.Settings.Recovery}, recordings)
}

// OpenRecovery gives the present recordings key to whoever has the recovery file and its code.
func OpenRecovery(l access.List, m MainKey, box []byte) (hpke.PrivateKey, error) {
	private, err := m.Recovery()
	if err != nil {
		return nil, err
	}
	return open(l, private, text.KeyRecovery{MainKey: l.MainKey, HPKE: lock.Public(private)}, l.Settings.Recordings, box)
}
