// Package appside is what only the app does: it makes the main key, and it opens what is locked for
// a person. Everything of a person is locked for one key of this person, and the private half of that
// one is locked by each of the person's security keys. So one touch opens it, and a further security
// key needs nothing else. No server and no device ever has any of these private keys.
package appside

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"errors"

	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// MainKey is the secret that the main key comes from (section 5.10 of the design). It lies only in the
// recovery file (File). No app keeps it.
type MainKey [32]byte

func NewMainKey() (m MainKey) {
	rand.Read(m[:])
	return m
}

// Key is the main key itself. The app signs with it and forgets it.
func (m MainKey) Key() (sign.Key, error) {
	seed, e1 := hkdf.Key(sha512.New384, m[:], nil, "proidentity-access/main-key/ml-dsa-65/v1", 32)
	b, e2 := hkdf.Key(sha512.New384, m[:], nil, "proidentity-access/main-key/p-256/v1", 48)
	if err := errors.Join(e1, e2); err != nil {
		return sign.Key{}, err
	}
	pq, e1 := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	classic, e2 := p256(b)
	return sign.Key{PQ: pq, Classic: classic}, errors.Join(e1, e2)
}

func (m MainKey) isOf(known text.Pair) error {
	k, err := m.Key()
	if err != nil {
		return err
	}
	if p, err := k.Public(); err != nil || p != known {
		return errors.New("appside: this belongs to another main key")
	}
	return nil
}

// Recovery is the private half of AccessSettings.Recovery: with it the recovery file opens every recording.
func (m MainKey) Recovery() (hpke.PrivateKey, error) {
	b, err := hkdf.Key(sha512.New384, m[:], nil, "proidentity-access/main-key/recovery/v1", 32)
	if err != nil {
		return nil, err
	}
	return lock.ParseKey(b)
}

// recoveryFile opens only with its code, which is written down and kept somewhere else.
type recoveryFile struct {
	Note    string       `json:"note"`
	Server  string       `json:"server"`
	MainKey text.Pair    `json:"main_key"`
	Salt    papers.Bytes `json:"salt"`
	Box     papers.Bytes `json:"box"`
}

const note = "Recovery file of ProIdentity Access, remote management. It opens only with its code of 32 characters. Whoever has both decides who may reach your devices and can see every recording. Keep them in two places, best with two people, and neither on the server nor on this computer."

// File is the encrypted copy, and the code to it. server is the name or address, for people.
func (m MainKey) File(server string) (file []byte, code string, err error) {
	k, err := m.Key()
	if err != nil {
		return nil, "", err
	}
	f := recoveryFile{Note: note, Server: server, Salt: make([]byte, 32)}
	if f.MainKey, err = k.Public(); err != nil {
		return nil, "", err
	}
	var random text.Hash
	rand.Read(random[:])
	rand.Read(f.Salt)
	code = text.ListCode(random)
	box, err := fileBox(code, f.Salt)
	if err != nil {
		return nil, "", err
	}
	f.Box = box.Seal(nil, nil, m[:], nil)
	file, err = json.MarshalIndent(f, "", "  ")
	return file, code, err
}

// OpenFile is for the day on which nobody has a security key any more.
func OpenFile(file []byte, code string) (m MainKey, public text.Pair, err error) {
	var f recoveryFile
	if err := json.Unmarshal(file, &f); err != nil {
		return m, public, errors.New("appside: this isn't a recovery file")
	}
	code, err = text.TypedCode(code)
	if err != nil {
		return m, public, err
	}
	box, err := fileBox(code, f.Salt)
	if err != nil {
		return m, public, err
	}
	b, err := box.Open(nil, nil, f.Box, nil)
	if err != nil || len(b) != len(m) {
		return m, public, errors.New("appside: the code doesn't open this file")
	}
	m = MainKey(b)
	return m, f.MainKey, m.isOf(f.MainKey)
}

// The code has 160 random bits, so nobody can try them out and it needs no slow function.
func fileBox(code string, salt []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha512.New384, []byte(code), salt, "proidentity-access/main-key/file/v1", 32)
	if err != nil {
		return nil, err
	}
	return box(k)
}

// box puts its random nonce in front by itself.
func box(key []byte) (cipher.AEAD, error) {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(c)
}
