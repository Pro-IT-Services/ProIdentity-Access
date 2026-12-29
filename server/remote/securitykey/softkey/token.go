package softkey

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"time"

	"proidentity/remote/approval"
	"proidentity/remote/attest"
	"proidentity/remote/text"
)

// Shared is the maker of the keys on test machines. Its private key is no secret, so whoever
// accepts its keys accepts everybody (securitykey.Policy, only with the tag softkey).
func Shared() *Maker {
	sum := sha256.Sum256([]byte("proidentity remote software keys for test machines"))
	k := must(ecdsa.ParseRawPrivateKey(elliptic.P256(), sum[:]))
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Software keys for test machines"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, PublicKey: k.Public()}
	return &Maker{certificate(c, c, k), k}
}

// Token is a software key with the methods of securitykey.Token. It touches itself.
type Token struct{ Key *Key }

type stored struct{ Credential, Private, Random []byte }

// OpenToken reads the key from a file, or makes one there.
func OpenToken(path string) (Token, error) {
	k := New(Shared())
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		b = must(json.Marshal(stored{k.Credential, must(k.private.Bytes()), k.random}))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return Token{}, err
		}
		return Token{k}, os.WriteFile(path, b, 0o600)
	}
	var s stored
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err == nil {
		k.private, err = ecdsa.ParseRawPrivateKey(elliptic.P256(), s.Private)
	}
	k.Credential, k.random = s.Credential, s.Random
	return Token{k}, err
}

// File is a software key that behaves like a real one: each registration is another credential, all in this file. So two
// people can use the same key, each with his own.
type File string

func (f File) read() (all []Token, err error) {
	b, err := os.ReadFile(string(f))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var list []stored
	if err == nil {
		err = json.Unmarshal(b, &list)
	}
	for _, s := range list {
		k := New(Shared())
		k.private, err = ecdsa.ParseRawPrivateKey(elliptic.P256(), s.Private)
		k.Credential, k.random = s.Credential, s.Random
		all = append(all, Token{k})
	}
	return all, err
}

func (f File) Register(ctx context.Context, v text.ApprovalRegisterKey, known [][]byte) ([]byte, error) {
	all, err := f.read()
	if err != nil {
		return nil, err
	}
	var list []stored
	for _, t := range append(all, Token{New(Shared())}) {
		if slices.ContainsFunc(known, func(c []byte) bool { return bytes.Equal(c, t.Key.Credential) }) {
			return nil, attest.ErrRegistered
		}
		list = append(list, stored{t.Key.Credential, must(t.Key.private.Bytes()), t.Key.random})
	}
	if err := os.MkdirAll(filepath.Dir(string(f)), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(string(f), must(json.Marshal(list)), 0o600); err != nil {
		return nil, err
	}
	all, err = f.read()
	return all[len(all)-1].Key.Register(v), err
}

func (f File) Sign(ctx context.Context, v text.Approval, keys []approval.Key, salt *text.Hash) (s approval.Signature, secret []byte, err error) {
	all, err := f.read()
	if err != nil {
		return s, nil, err
	}
	err = approval.ErrUnknownKey
	for _, t := range all {
		if s, secret, err = t.Sign(ctx, v, keys, salt); err == nil {
			break
		}
	}
	return s, secret, err
}

func (t Token) Register(ctx context.Context, v text.ApprovalRegisterKey, known [][]byte) ([]byte, error) {
	for _, c := range known {
		if bytes.Equal(c, t.Key.Credential) {
			return nil, attest.ErrRegistered
		}
	}
	return t.Key.Register(v), ctx.Err()
}

func (t Token) Sign(ctx context.Context, v text.Approval, keys []approval.Key, salt *text.Hash) (s approval.Signature, secret []byte, err error) {
	for _, k := range keys {
		if bytes.Equal(k.Credential, t.Key.Credential) {
			var raw []byte
			if salt != nil {
				raw = salt[:]
			}
			s, secret = t.Key.Sign(v, raw)
			return s, secret, ctx.Err()
		}
	}
	return s, nil, approval.ErrUnknownKey
}
