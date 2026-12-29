package terminal

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/terminal/kexdata"
	"proidentity/remote/text"
)

// ProveHostKey runs on the device. Only who has the private host key can make the proof, and
// it counts for this one agent only.
func ProveHostKey(host ssh.Signer, mainKey text.Fingerprint, agent text.Hash) ([]byte, error) {
	b, err := text.Bytes(text.LinkHostKey{MainKey: mainKey, Agent: agent, HostKey: host.PublicKey().Marshal()})
	if err != nil {
		return nil, err
	}
	sig, err := signWith(host, b, SignatureAlgos(host.PublicKey().Type())[0])
	if err != nil {
		return nil, err
	}
	return ssh.Marshal(sig), nil
}

func signWith(s ssh.Signer, data []byte, algo string) (*ssh.Signature, error) {
	if a, ok := s.(ssh.AlgorithmSigner); ok { // RSA, or it would be SHA-1
		return a.SignWithAlgorithm(rand.Reader, data, algo)
	}
	return s.Sign(rand.Reader, data)
}

// CheckHostProof is the other side of it, in the app at every login and on the server.
func CheckHostProof(proof, hostKey []byte, mainKey text.Fingerprint, agent text.Hash) error {
	key, err := ssh.ParsePublicKey(hostKey)
	if err != nil {
		return err
	}
	b, err := text.Bytes(text.LinkHostKey{MainKey: mainKey, Agent: agent, HostKey: hostKey})
	if err != nil {
		return err
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(proof, sig); err != nil {
		return err
	}
	if len(sig.Rest) > 0 || sig.Format != SignatureAlgos(key.Type())[0] {
		return errors.New("the proof has a wrong form")
	}
	return key.Verify(b, sig)
}

// login answers the one question for the login of a connection. It never signs a text from
// the agent: it writes the text itself, with the session number it has calculated. A password
// leaves the app only after the same checks. Agent and device then see it, always.
func (o *Options) login(l *LoginWanted, cookie []byte, mainKey text.Fingerprint, agent text.Hash) ([]byte, error) {
	if (o.Key == nil) != (l.Algo == "") {
		return nil, errors.New("the agent asks for another kind of login")
	}
	if o.Other != nil {
		if !bytes.Equal(l.HostKey, o.Other.HostKey) {
			return nil, errors.New("this isn't the host key from when the device was added")
		}
		// Nobody checks an old key exchange: with SHA-1 two of them can be made equal, so a signature could
		// open another server. A password is seen by the device in between in any case, which checks the host key.
		if o.Other.Old {
			if o.Key != nil {
				return nil, errors.New("with old encryption only a password is possible")
			}
			return o.Password()
		}
	} else if err := CheckHostProof(l.HostProof, l.HostKey, mainKey, agent); err != nil {
		return nil, fmt.Errorf("the device hasn't proven its SSH host key: %w", err)
	}
	d, err := l.exchange()
	if err != nil {
		return nil, err
	}
	r, err := kexdata.Verify(d, [][]byte{l.HostKey}, cookie)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(r.SessionID, l.SessionID) {
		return nil, errors.New("the agent names another session number than the calculated one")
	}
	if o.Key == nil {
		return o.Password()
	}
	pub := o.Key.PublicKey()
	name, err := publicKeyAlgo(pub.Type(), l.Algo)
	if err != nil {
		return nil, err
	}
	sig, err := signWith(o.Key, userAuthText(r.SessionID, o.User, name, pub.Marshal()), l.Algo)
	if err != nil {
		return nil, err
	}
	return ssh.Marshal(sig), nil
}

// userAuthText is the text of RFC 4252, section 7. The service is always ssh-connection.
func userAuthText(session []byte, user, algo string, pub []byte) []byte {
	return ssh.Marshal(struct {
		Session []byte
		Type    byte
		User    string
		Service string
		Method  string
		HasSig  bool
		Algo    string
		Pub     []byte
	}{session, 50, user, "ssh-connection", "publickey", true, algo, pub})
}

// publicKeyAlgo gives the name that stands in the login for a kind of key and a method of
// signing, and refuses RSA with SHA-1.
func publicKeyAlgo(keyType, algo string) (string, error) {
	if !slices.Contains(SignatureAlgos(keyType), algo) {
		return "", fmt.Errorf("signature method %q isn't accepted for a key of the type %q", algo, keyType)
	}
	switch {
	case keyType == ssh.KeyAlgoRSA:
		return algo, nil
	case keyType == ssh.CertAlgoRSAv01 && algo == ssh.KeyAlgoRSASHA256:
		return ssh.CertAlgoRSASHA256v01, nil
	case keyType == ssh.CertAlgoRSAv01:
		return ssh.CertAlgoRSASHA512v01, nil
	}
	return keyType, nil
}

// SignatureAlgos are the methods of signing for a kind of key or certificate, best first.
func SignatureAlgos(keyType string) []string {
	switch keyType {
	case ssh.KeyAlgoRSA, ssh.CertAlgoRSAv01:
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	case ssh.CertAlgoED25519v01:
		return []string{ssh.KeyAlgoED25519}
	case ssh.CertAlgoECDSA256v01:
		return []string{ssh.KeyAlgoECDSA256}
	case ssh.CertAlgoECDSA384v01:
		return []string{ssh.KeyAlgoECDSA384}
	case ssh.CertAlgoECDSA521v01:
		return []string{ssh.KeyAlgoECDSA521}
	case ssh.CertAlgoSKED25519v01:
		return []string{ssh.KeyAlgoSKED25519}
	case ssh.CertAlgoSKECDSA256v01:
		return []string{ssh.KeyAlgoSKECDSA256}
	}
	return []string{keyType}
}
