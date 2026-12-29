package update

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"proidentity/remote/relsig"
)

// The names of the signed text and its signatures in the folder "agents" of a server.
const (
	FileText       = "release.txt"
	FileSignatures = "release.sig"
)

// Package is the folder "agents" that comes with every server, in its package and in the Docker image: the agent for all
// systems, in one version. The build of the server and of the image stops with the error of Open, and the server gives nothing
// out then.
type Package struct {
	*relsig.AgentRelease
	Text       []byte
	Signatures string

	folder string
}

// Open checks everything: both signatures, the text, that every file is there with its size and checksum, and that
// nothing else lies there.
func Open(folder string, keys *relsig.Keys) (*Package, error) {
	p := &Package{folder: folder}
	var err error
	if p.Text, err = os.ReadFile(filepath.Join(folder, FileText)); err != nil {
		return nil, err
	}
	signatures, err := os.ReadFile(filepath.Join(folder, FileSignatures))
	if err != nil {
		return nil, err
	}
	p.Signatures = string(signatures)
	if p.AgentRelease, err = keys.CheckAgent(p.Text, p.Signatures); err != nil {
		return nil, err
	}
	names := []string{FileText, FileSignatures}
	for _, s := range relsig.AgentSystems {
		f, ok := p.File(s)
		if !ok {
			return nil, fmt.Errorf("the release of the agent has no file for %s", s)
		}
		names = append(names, f.File)
		if err := check(filepath.Join(folder, f.File), f); err != nil {
			return nil, err
		}
	}
	all, err := os.ReadDir(folder)
	if err != nil {
		return nil, err
	}
	for _, f := range all {
		if !slices.Contains(names, f.Name()) || !f.Type().IsRegular() {
			return nil, fmt.Errorf("%s lies in the folder of the agent, but the signed text doesn't name it", f.Name())
		}
	}
	return p, nil
}

func check(path string, want relsig.AgentFile) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return Copy(io.Discard, f, want)
}

// Copy reads a file of a release from r, and writes it to w. An error means that what was written isn't that file, and has to
// be deleted. It never reads more than one byte beyond its size.
func Copy(w io.Writer, r io.Reader, want relsig.AgentFile) error {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(r, want.Size+1))
	if err != nil {
		return err
	}
	if n != want.Size || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
		return fmt.Errorf("%s: size or checksum isn't the one in the signed text", want.File)
	}
	return nil
}

// Open is the file for a system, to give it out.
func (p *Package) Open(system string) (*os.File, error) {
	f, ok := p.File(system)
	if !ok {
		return nil, errors.New("the agent has no file for this system")
	}
	return os.Open(filepath.Join(p.folder, f.File))
}
