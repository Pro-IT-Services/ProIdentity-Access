package scanner

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"proidentity/remote/scan"
	"proidentity/remote/store"
)

// Files are those of ClamAV's makers. A .cld is one that freshclam has brought up to date here, and only the .cvd has their signature on it.
var Files = []string{"main.cvd", "daily.cvd", "bytecode.cvd"}

// headLong is what stands before the contents of each of them.
const headLong = 512

// Read says how old the signatures in a folder are. It believes only what lies inside the file, which ClamAV's makers have signed and
// freshclam has checked.
func Read(folder string) (s Signatures, err error) {
	if _, err := newer(folder, "main"); err != nil {
		return s, err
	}
	daily, err := newer(folder, "daily")
	if err != nil {
		return s, err
	}
	f, err := os.Open(daily)
	if err != nil {
		return s, err
	}
	defer f.Close()
	if _, err := f.Seek(headLong, io.SeekStart); err != nil {
		return s, err
	}
	r := io.Reader(bufio.NewReader(f))
	if b, err := r.(*bufio.Reader).Peek(2); err == nil && string(b) == "\x1f\x8b" {
		if r, err = gzip.NewReader(r); err != nil {
			return s, err
		}
	}
	for all := tar.NewReader(r); ; {
		h, err := all.Next()
		if err != nil {
			return s, fmt.Errorf("%s doesn't say how old it is: %w", daily, err)
		}
		if h.Name != "daily.info" {
			continue
		}
		line, err := bufio.NewReader(io.LimitReader(all, headLong)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return s, err
		}
		made, number, level, err := scan.Signatures([]byte(strings.TrimSpace(line)))
		return Signatures{folder, made, fmt.Sprintf("%s %d %d %d", folder, number, level, made.Unix())}, err
	}
}

func newer(folder, name string) (path string, err error) {
	var at time.Time
	for _, end := range []string{".cld", ".cvd"} {
		p := filepath.Join(folder, name+end)
		if i, e := os.Stat(p); e == nil && i.ModTime().After(at) {
			path, at = p, i.ModTime()
		}
	}
	if path == "" {
		return "", fmt.Errorf("there are no signatures in %s: %w", folder, fs.ErrNotExist)
	}
	return path, nil
}

// Newest are those of the folder with the newer ones.
func Newest(folders ...string) (best Signatures, err error) {
	for _, f := range folders {
		s, e := Read(f)
		if e != nil {
			err = errors.Join(err, e)
		} else if s.Made.After(best.Made) {
			best = s
		}
	}
	if best.Folder != "" {
		err = nil
	}
	return best, err
}

// FromHere gives files in the folder from to ClamAV's own freshclam, which checks who has made them, and puts them into the folder to. It asks
// only this program, at an address that nobody else can reach, so ClamAV's rules about how often one may ask don't count here.
func FromHere(ctx context.Context, from, to string) error {
	// Debian's rules for freshclam (AppArmor) let it work only in the system's own folder and in this one.
	work, err := os.MkdirTemp("/var/tmp", "proidentity-scanner-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	web := &http.Server{Handler: http.FileServerFS(os.DirFS(from)), ReadHeaderTimeout: 10 * time.Second}
	defer web.Close()
	go func() { _ = web.Serve(l) }()
	settings, checked := filepath.Join(work, "freshclam.conf"), filepath.Join(work, "checked")
	if err := errors.Join(os.Mkdir(checked, 0o700), os.WriteFile(settings, []byte("PrivateMirror http://"+l.Addr().String()+"\nScriptedUpdates no\nTestDatabases no\nDatabaseDirectory "+checked+"\n"), 0o600)); err != nil {
		return err
	}
	ctx, stop := context.WithTimeout(ctx, 10*time.Minute)
	defer stop()
	c := exec.CommandContext(ctx, "freshclam", "--config-file="+settings, "--stdout")
	c.WaitDelay = time.Second
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("freshclam doesn't take the signatures: %w: %.500s", err, out)
	}
	for _, name := range Files {
		b, err := os.ReadFile(filepath.Join(checked, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err = errors.Join(err, store.Write(filepath.Join(to, name), 0o644, b)); err != nil {
			return err
		}
	}
	return nil
}
