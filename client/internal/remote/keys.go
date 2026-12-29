package remote

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"wg-client/internal/secretstore"

	"proidentity/remote/sign"
)

// appKey is this app's own key for the links, for one person on one server. It lies where
// the app has its other secrets and stays there when the person signs out.
func appKey(address, person string) (sign.Key, error) {
	if person == "" {
		return sign.Key{}, errors.New("the server doesn't say who is signed in")
	}
	name := "remote-app-key/" + address + "/" + person
	b, err := secretstore.Get(name)
	if errors.Is(err, secretstore.ErrNotFound) {
		seeds := sign.NewSeeds()
		if err := secretstore.Put(name, seeds[:]); err != nil {
			return sign.Key{}, err
		}
		return seeds.Key()
	}
	if err != nil {
		return sign.Key{}, err
	}
	if len(b) != len(sign.Seeds{}) {
		return sign.Key{}, errors.New("the app's own key is damaged")
	}
	return sign.Seeds(b).Key()
}

// Codes for a key file that can't be used.
const (
	codePassphrase = "passphrase" // it needs one, or another one
	codePuTTY      = "putty-key"
	codeKeyFile    = "key-file"
)

// ChooseKeyFile shows the system's dialog and returns the name of the chosen file, "" if none
// was chosen. The page never gets the path or the contents, and Connect takes only a file
// that was chosen here.
func (s *Service) ChooseKeyFile() (string, error) {
	path, err := s.host.ChooseFile()
	if err != nil || path == "" {
		return "", err
	}
	name := filepath.Base(path)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keyFiles[name] = path
	return name, nil
}

// sshKey reads a key file for one login. Nothing of it is kept.
func (s *Service) sshKey(name, passphrase string) (ssh.Signer, error) {
	s.mu.Lock()
	path := s.keyFiles[name]
	s.mu.Unlock()
	f, err := os.Stat(path)
	if err != nil {
		return nil, problem(codeKeyFile, err)
	}
	if f.Size() > 64<<10 {
		return nil, problem(codeKeyFile, errors.New("this file is too large for a key"))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, problem(codeKeyFile, err)
	}
	defer clear(b)
	if bytes.HasPrefix(b, []byte("PuTTY-User-Key-File")) {
		return nil, problem(codePuTTY, nil)
	}
	k, err := ssh.ParsePrivateKey(b)
	if _, locked := errors.AsType[*ssh.PassphraseMissingError](err); locked {
		if k, err = ssh.ParsePrivateKeyWithPassphrase(b, []byte(passphrase)); err != nil {
			return nil, problem(codePassphrase, err)
		}
	}
	if err != nil {
		return nil, problem(codeKeyFile, err)
	}
	return k, nil
}
