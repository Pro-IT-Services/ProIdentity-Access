// Package updatetest makes releases of the agent for tests, signed with the public test keys of relsig. Only tests use it,
// so no program contains them.
package updatetest

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"proidentity/remote/relsig"
	"proidentity/remote/relsig/testdata"
	"proidentity/remote/update"
)

// Key is one test pair, with its private halves.
type Key struct {
	Ed25519Seed []byte `json:"ed25519_seed"`
	MLDSA65Seed []byte `json:"mldsa65_seed"`
	Ed25519     []byte `json:"ed25519"`
	MLDSA65     []byte `json:"mldsa65"`
	ID          string `json:"id"`
}

// Private are the pairs "release", "offline", "next-release" and "next-offline".
func Private(t testing.TB) map[string]Key {
	t.Helper()
	keys := map[string]Key{}
	if err := json.Unmarshal(testdata.Keys, &keys); err != nil {
		t.Fatal(err)
	}
	return keys
}

// Keys is what a program knows that trusts the test keys, also without the tag relsigtest.
func Keys(t testing.TB) *relsig.Keys {
	k := Private(t)
	return &relsig.Keys{Release: k["release"].Public(), Offline: k["offline"].Public()}
}

func (k Key) Public() relsig.Public { return relsig.Public{Ed25519: k.Ed25519, MLDSA65: k.MLDSA65} }

// Sign gives the file with the signatures of a text.
func (k Key) Sign(t testing.TB, text []byte) string {
	t.Helper()
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), k.MLDSA65Seed)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := pq.SignDeterministic(text, nil)
	if err != nil {
		t.Fatal(err)
	}
	return "key " + k.ID + "\n" + relsig.Line("ed25519", ed25519.Sign(ed25519.NewKeyFromSeed(k.Ed25519Seed), text)) + relsig.Line("mldsa65", signature)
}

// Folder makes the folder "agents" of a server. Every file holds what contents gives for its system, or the name of the
// system. oldest is "0.0.0" if all older versions may still run.
func Folder(t testing.TB, version, oldest string, contents map[string][]byte) string {
	t.Helper()
	folder := t.TempDir()
	r := &relsig.AgentRelease{Version: version, Date: time.Now().UTC().Truncate(time.Second), Oldest: oldest, MinWindows: "10.0.14393"}
	for _, s := range relsig.AgentSystems {
		b, ok := contents[s]
		if !ok {
			b = []byte("agent " + version + " for " + s)
		}
		sum := sha256.Sum256(b)
		f := relsig.AgentFile{System: s, File: "agent-" + version + "-" + s, Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:])}
		write(t, folder, f.File, b)
		r.Files = append(r.Files, f)
	}
	text, err := r.Text()
	if err != nil {
		t.Fatal(err)
	}
	write(t, folder, update.FileText, text)
	write(t, folder, update.FileSignatures, []byte(Private(t)["release"].Sign(t, text)))
	return folder
}

func write(t testing.TB, folder, name string, b []byte) {
	if err := os.WriteFile(filepath.Join(folder, name), b, 0o755); err != nil {
		t.Fatal(err)
	}
}
