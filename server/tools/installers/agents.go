//go:build remote

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"proidentity/remote/relsig"
	"proidentity/remote/update"
)

// A server with remote management also brings the agent for its computers. Of the folder agents only the signed text and its
// signatures are in the source.
//
// With -agents FOLDER it looks only at this one, and loads nothing: release.ps1 does that with a finished package.
func init() {
	folder := flag.String("agents", "", "check only the agents in this folder")
	alone = func() bool {
		if *folder == "" {
			return false
		}
		p, err := update.Open(*folder, relsig.Builtin())
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %s: %v\n", *folder, err)
			os.Exit(1)
		}
		fmt.Printf("agent %s: all %d files are genuine\n", p.Version, len(p.Files))
		return true
	}
	others = append(others, func(t *tool) error {
		p, err := t.agents("agents", relsig.Builtin())
		if err != nil {
			return fmt.Errorf("agents: %w", err)
		}
		fmt.Fprintf(t.out, "agent %s: all %d files checked\n", p.Version, len(p.Files))
		return nil
	})
}

func (t *tool) agents(folder string, keys *relsig.Keys) (*update.Package, error) {
	text, err := os.ReadFile(filepath.Join(folder, update.FileText))
	if err != nil {
		return nil, err
	}
	signatures, err := os.ReadFile(filepath.Join(folder, update.FileSignatures))
	if err != nil {
		return nil, err
	}
	r, err := keys.CheckAgent(text, string(signatures))
	if err != nil {
		return nil, err
	}
	for _, f := range r.Files {
		if err := t.provide(folder, installer{f.File, f.Size, f.SHA256}); err != nil {
			return nil, err
		}
	}
	return update.Open(folder, keys) // as the server does at its start
}
