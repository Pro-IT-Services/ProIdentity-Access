package relsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrNoKeys: built before the keys were made. Such a program accepts nothing.
	ErrNoKeys = errors.New("this program was built without release keys")
	// ErrUnknownKey: neither built in nor named by a list this program can check.
	// Either the keys were replaced or the package is false; that looks the same.
	ErrUnknownKey = errors.New("signed with a key that this program doesn't know")
	// ErrWithdrawnKey: a known key that no longer counts.
	ErrWithdrawnKey = errors.New("signed with a key that was withdrawn")
	// ErrDamagedList: signed with the key that a damaged kept list names (Restore).
	ErrDamagedList = errors.New("the list of keys kept here is damaged, so its new key doesn't count until a complete list arrives")

	errMLDSA65 = errors.New("the ML-DSA signature is missing or wrong")
)

const (
	mldsa65PublicKeySize = 1952
	mldsa65SignatureSize = 3309
)

// Public is the public half of a pair. Only both keys together are "the key".
type Public struct {
	Ed25519 []byte
	MLDSA65 []byte
}

func (p Public) complete() bool {
	return len(p.Ed25519) == ed25519.PublicKeySize && len(p.MLDSA65) == mldsa65PublicKeySize
}

// ID returns the key ID in hex, or "" if a half is missing.
func (p Public) ID() string {
	if !p.complete() {
		return ""
	}
	sum := sha256.Sum256(bytes.Join([][]byte{[]byte("proidentity-release-key-id-v1\n"), p.Ed25519, p.MLDSA65}, nil))
	return hex.EncodeToString(sum[:])
}

// ShortCode returns the form of a key ID that people compare: its first 80 bits
// in Crockford's alphabet.
func ShortCode(id string) string {
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != sha256.Size {
		return ""
	}
	s := base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").EncodeToString(b[:10])
	return s[:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:]
}

// Verify checks both signatures. Built with Go before 1.27 it can only check the
// first one, and that the second one is there.
func (p Public) Verify(text, ed25519Sig, mldsa65Sig []byte) error {
	if !p.complete() {
		return ErrNoKeys
	}
	if !ed25519.Verify(p.Ed25519, text, ed25519Sig) {
		return errors.New("the Ed25519 signature is missing or wrong")
	}
	if len(mldsa65Sig) != mldsa65SignatureSize || !verifyMLDSA65(p.MLDSA65, text, mldsa65Sig) {
		return errMLDSA65
	}
	return nil
}

// Keys says which release key counts: the built-in one, or the one named by the
// newest list of keys.
type Keys struct {
	Release Public
	Offline Public // signs only lists of keys
	Number  int64  // of the list that named the built-in release key, 0 if none did

	list list
}

// list is a list of keys that the offline key has signed.
type list struct {
	number  int64
	key     Public
	text    string
	lines   string
	damaged bool // kept, but its ML-DSA signature is missing or wrong
}

// Builtin returns the keys compiled into this program.
func Builtin() *Keys {
	return &Keys{
		Release: Public{decode(releaseEd25519), decode(releaseMLDSA65)},
		Offline: Public{decode(offlineEd25519), decode(offlineMLDSA65)},
		Number:  keysNumber,
	}
}

func decode(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil // "no key", like a wrong length
	}
	return b
}

// Current returns the release key that counts and the number of the list that says so.
func (k *Keys) Current() (Public, int64) {
	if k.list.number > k.Number {
		return k.list.key, k.list.number
	}
	return k.Release, k.Number
}

// Take takes over the list of keys in sigs, if there is one with a higher number,
// and reports whether it did. Then the program stores Kept, and gives it to Restore
// at the next start. An error only says why a list was ignored.
func (k *Keys) Take(sigs string) (bool, error) {
	s, err := parseSigs(sigs)
	if err != nil {
		return false, err
	}
	return k.take(s)
}

// Kept returns the list that was taken over, or "".
func (k *Keys) Kept() string { return k.list.lines }

// Restore takes over the list that this program, or the one before it, had kept.
//
// A program built with Go before 1.27 may have kept one with a wrong ML-DSA signature,
// because it can't check that half. Dropping it would let the withdrawn key count
// again. So such a list still withdraws that key, but the new one counts only after
// Take got a complete copy. Until then Damaged is true, and the person has to see it.
func (k *Keys) Restore(kept string) error {
	s, err := parseSigs(kept)
	if err != nil {
		return err
	}
	l, err := k.readList(s)
	if err != nil && !l.damaged {
		return err
	}
	if _, n := k.Current(); l.number > n {
		k.list = l
	}
	return nil
}

// Damaged reports whether only a damaged list says which key counts (Restore).
func (k *Keys) Damaged() bool { return k.list.damaged }

func (k *Keys) take(s map[string][]byte) (bool, error) {
	if s["keys-text"] == nil {
		return false, nil
	}
	l, err := k.readList(s)
	if err != nil {
		return false, err
	}
	// The same list once more counts only if it repairs the kept one.
	repairs := k.list.damaged && l.text == k.list.text
	if _, n := k.Current(); l.number <= n && !repairs {
		return false, nil
	}
	k.list = l
	return true, nil
}

// readList also returns a list that fails only its ML-DSA half, marked as damaged and
// with an error. Only Restore has a use for it.
func (k *Keys) readList(s map[string][]byte) (list, error) {
	notSigned := errors.New("the list of keys isn't signed by the offline key of this program")
	err := k.Offline.Verify(s["keys-text"], s["keys-ed25519"], s["keys-mldsa65"])
	if err != nil && err != errMLDSA65 {
		return list{}, notSigned
	}
	damaged := err != nil
	v, err := parse(keyList, s["keys-text"], listFields("", time.Time{}, ""))
	if err != nil {
		return list{}, err
	}
	if _, err := parseDate(v["date"]); err != nil {
		return list{}, err
	}
	if !countRe.MatchString(v["number"]) {
		return list{}, errors.New("the list of keys has a malformed number")
	}
	l := list{key: Public{s["pub-ed25519"], s["pub-mldsa65"]}, text: string(s["keys-text"]), damaged: damaged}
	if l.key.ID() == "" || l.key.ID() != v["key"] {
		return list{}, errors.New("the new key isn't the one the list of keys names")
	}
	l.number, _ = strconv.ParseInt(v["number"], 10, 64) // countRe allows only what fits
	for _, name := range []string{"keys-text", "keys-ed25519", "keys-mldsa65", "pub-ed25519", "pub-mldsa65"} {
		l.lines += Line(name, s[name])
	}
	if damaged {
		return l, notSigned
	}
	return l, nil
}

func listFields(number string, date time.Time, id string) [][2]string {
	return [][2]string{{"number", number}, {"date", date.UTC().Format(dateForm)}, {"key", id}}
}

// ListText returns the text of a list of keys, for the offline key to sign.
func ListText(number int64, date time.Time, key Public) []byte {
	return format(keyList, listFields(strconv.FormatInt(number, 10), date, key.ID()))
}

// Check returns the release that text describes, if the key that counts has signed
// it and it is for this product (label) and system. A list of keys in sigs is taken
// over first, because it may withdraw the very key of this text.
//
// Left to the caller: is the version newer, and has the file this size and checksum?
func (k *Keys) Check(label, system string, text []byte, sigs string) (*Release, error) {
	if !k.Release.complete() || !k.Offline.complete() {
		return nil, ErrNoKeys
	}
	s, err := parseSigs(sigs)
	if err != nil {
		return nil, err
	}
	k.take(s) // a list that doesn't count is ignored, the key below decides
	key, err := k.find(s)
	if err != nil {
		return nil, err
	}
	if err := key.Verify(text, s["ed25519"], s["mldsa65"]); err != nil {
		return nil, err
	}
	r, err := ParseRelease(label, text)
	if err != nil {
		return nil, err
	}
	if r.System != system {
		return nil, errors.New("the package is for another system")
	}
	return r, nil
}

// find returns the key named in s if it is the one that counts.
func (k *Keys) find(s map[string][]byte) (Public, error) {
	id := string(s["key"])
	if !hashRe.MatchString(id) {
		return Public{}, errors.New("the signatures don't say which key made them")
	}
	current, _ := k.Current()
	if id == current.ID() {
		if k.list.damaged {
			return Public{}, ErrDamagedList
		}
		return current, nil
	}
	if id == k.Release.ID() {
		return Public{}, ErrWithdrawnKey
	}
	// Named by a list, but we have a newer one.
	if l, err := k.readList(s); err == nil && id == l.key.ID() {
		return Public{}, ErrWithdrawnKey
	}
	return Public{}, ErrUnknownKey
}

// Line returns one line of a signature file.
func Line(name string, value []byte) string {
	return name + " " + base64.StdEncoding.EncodeToString(value) + "\n"
}

// parseSigs reads a signature file: one "name value" per line, base64 except for
// the key ID. Unknown names are skipped, so later versions can add some.
func parseSigs(sigs string) (map[string][]byte, error) {
	body, ok := strings.CutSuffix(sigs, "\n")
	if !ok {
		return nil, errors.New("the signatures don't end with a complete line")
	}
	s := map[string][]byte{}
	for _, l := range strings.Split(body, "\n") {
		name, value, ok := strings.Cut(l, " ")
		if !ok || name == "" {
			return nil, errors.New("the signatures have a malformed line")
		}
		if _, twice := s[name]; twice {
			return nil, errors.New("the signatures have an entry twice")
		}
		switch name {
		case "key":
			s[name] = []byte(value)
		case "ed25519", "mldsa65", "keys-text", "keys-ed25519", "keys-mldsa65", "pub-ed25519", "pub-mldsa65":
			b, err := base64.StdEncoding.DecodeString(value)
			// Go's decoder skips carriage returns and takes loose ends.
			if err != nil || base64.StdEncoding.EncodeToString(b) != value {
				return nil, errors.New("the signatures have an entry that isn't base64")
			}
			s[name] = b
		default:
			s[name] = nil
		}
	}
	return s, nil
}
