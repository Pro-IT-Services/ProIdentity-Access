package remote

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"proidentity/remote/papers"
	"proidentity/remote/relsig"
	"proidentity/remote/update"
)

// The Remote Desktop part (rdphelper with FreeRDP) reads what a hostile Windows may send, so a hole in it has to be closed within days and
// not with the next app. Each release of the agent has the same program among its files, signed with the release key. The app takes it from
// there: only if it is newer than what it has, only after a look at signature and checksum, and never back to an older one. On a Mac it lies
// inside the signed app, so there a new one comes only with that.

const (
	helperSystem  = "windows-amd64-rdphelper"
	codeOldHelper = "old-helper" // a release says that ours may not run any more, and there is no newer one
	fileReleased  = "release.json" // the release that it belongs to
)

// startKept is replaced in tests.
var startKept = startHelper

// helperPath is the loaded program of this version, or something else in its folder.
func (s *Service) helperPath(version string) string {
	return filepath.Join(s.host.Folder, "rdphelper", "rdphelper-"+version+".exe")
}

// kept is the one that this app has loaded. Its signature and checksum are looked at each time. nil: there is none, or it was changed. Until
// hold is closed, nobody can change the program, put another one in its place or rename its folder: what was checked is what starts.
func (s *Service) kept() (r *relsig.AgentRelease, hold io.Closer) {
	var x papers.Released
	b, err := os.ReadFile(filepath.Join(s.host.Folder, "rdphelper", fileReleased))
	if err != nil || json.Unmarshal(b, &x) != nil {
		return nil, nil
	}
	if r, err = releaseKeys().CheckAgent(x.Release, string(x.Signatures)); err != nil {
		return nil, nil
	}
	want, ok := r.File(helperSystem)
	f, err := openHeld(s.helperPath(r.Version))
	if err != nil {
		return nil, nil
	}
	if !ok || update.Copy(io.Discard, f, want) != nil {
		f.Close()
		return nil, nil
	}
	return r, f
}

// newestHelper gives what starts the next Remote Desktop. The one that came with the app belongs to update.Version.
func (s *Service) newestHelper(ctx context.Context, in SignIn) (start func() (*DesktopHelper, error), err error) {
	have, start := update.Version, s.host.Desktop
	loaded, hold := s.kept()
	if hold != nil {
		hold.Close() // the person may need long for the password
	}
	if loaded != nil && relsig.Newer(loaded.Version, have) {
		have = loaded.Version
	} else {
		loaded = nil
	}
	ctx, cancel := context.WithTimeout(ctx, loadTime)
	defer cancel()
	if r, err := s.released(ctx, in); err == nil && runtime.GOOS == "windows" && relsig.Newer(r.Version, have) { // without a server that has one it goes on with what is there
		if s.loadHelper(ctx, in, r) == nil {
			have, loaded = r.Version, r
		}
	}
	newest, err := s.memory.newestAgent(nil)
	if err != nil {
		return nil, err
	}
	if newest != nil && relsig.Newer(newest.Oldest, have) {
		return nil, &Problem{codeOldHelper, have}
	}
	if loaded != nil {
		start = func() (*DesktopHelper, error) {
			r, hold := s.kept()
			if hold != nil {
				defer hold.Close()
			}
			if r == nil || r.Version != have {
				return nil, errors.New("the loaded program was changed")
			}
			return startKept(s.helperPath(have))
		}
	}
	return start, nil
}

// loadHelper loads the one of this release, and takes the one before away. If it is interrupted, the checksum doesn't fit, and the next
// time loads it again.
func (s *Service) loadHelper(ctx context.Context, in SignIn, r *relsig.AgentRelease) error {
	path := s.helperPath(r.Version)
	folder := filepath.Dir(path)
	x, err := s.memory.agent() // released has just remembered it
	if err != nil {
		return err
	}
	b, e1 := json.Marshal(x)
	if err := errors.Join(e1, os.MkdirAll(folder, 0o700)); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := errors.Join(s.loadAgent(ctx, in, r, helperSystem, f), f.Close()); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(folder, fileReleased), b, 0o600); err != nil {
		return err
	}
	old, _ := filepath.Glob(s.helperPath("*"))
	for _, p := range old {
		if p != path {
			_ = os.Remove(p) // one that still runs goes the next time
		}
	}
	return nil
}
