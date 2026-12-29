package files

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"proidentity/remote/text"
)

// This file is Source and Place on this computer: for the app, and for the helper that runs as the
// person at a Windows PC. os.Root keeps everything within one folder, whatever stands in a path.

// Chosen are files and folders that the person has chosen here: dropped, or from the clipboard.
type Chosen struct {
	names  []string
	in     map[string]*os.Root // the folder in which each one lies
	listed map[string]bool     // by List. Nothing else can be opened, whoever asks for it
}

func Choose(paths []string) (*Chosen, error) { return ChooseIn(paths, os.OpenRoot) }

// ChooseIn is Choose for somebody who opens the folders himself, and with that decides which ones may be opened.
func ChooseIn(paths []string, in func(folder string) (*os.Root, error)) (_ *Chosen, err error) {
	c := &Chosen{in: map[string]*os.Root{}, listed: map[string]bool{}}
	defer func() {
		if err != nil {
			c.Close()
		}
	}()
	if len(paths) == 0 {
		return nil, &Stop{WhyNothing, ""}
	}
	if len(paths) > MaxNames {
		return nil, &Stop{WhyTooMany, ""}
	}
	for _, p := range paths {
		n := spelled(filepath.Base(p))
		if err := CheckName(n); err != nil {
			return nil, err
		}
		if c.in[n] != nil {
			return nil, &Stop{WhyName, n} // two with this name, from two folders
		}
		if c.in[n], err = in(filepath.Dir(p)); err != nil {
			return nil, plain(err)
		}
		c.names = append(c.names, n)
	}
	return c, nil
}

func (c *Chosen) List(ctx context.Context) (names []string, all []Item, left uint32, err error) {
	for _, n := range c.names {
		err := fs.WalkDir(c.in[n].FS(), n, func(p string, d fs.DirEntry, err error) error {
			if err == nil {
				err = ctx.Err()
			}
			if err != nil {
				return About(p, plain(err))
			}
			i, err := d.Info()
			if err != nil {
				return About(p, plain(err))
			}
			p = spelled(p)
			if CheckInner(p) != nil || !i.IsDir() && !i.Mode().IsRegular() {
				if left++; p == n {
					return &Stop{WhyName, n}
				}
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if len(all) == MaxFiles {
				return &Stop{WhyTooMany, ""}
			}
			item := Item{Path: p, Folder: i.IsDir(), Time: uint64(max(i.ModTime().Unix(), 0))}
			if !item.Folder {
				item.Size, c.listed[p] = uint64(i.Size()), true
			}
			all = append(all, item)
			return nil
		})
		if err != nil {
			return nil, nil, left, plain(err)
		}
	}
	return c.names, all, left, nil
}

func (c *Chosen) Open(p string) (io.ReadCloser, error) {
	n, _, _ := strings.Cut(p, "/")
	r := c.in[n]
	if r == nil || !c.listed[p] {
		return nil, &Stop{WhyNotFound, p}
	}
	f, err := r.Open(p)
	if err != nil {
		return nil, plain(err)
	}
	return opened{f}, nil
}

type opened struct{ *os.File }

func (o opened) Read(b []byte) (int, error) {
	n, err := o.File.Read(b)
	return n, plain(err)
}

func (c *Chosen) Close() error {
	for _, r := range c.in {
		if r != nil {
			_ = r.Close()
		}
	}
	return nil
}

// Arriving is a folder of this computer in which a copy arrives. Until Release each file lies under a number.
type Arriving struct {
	// Shut: nobody can open a file before Release. For a copy that has to be checked.
	Shut bool
	// Asks: a name that is taken is refused (WhyExists), unless it is a file and stands in Replace. Otherwise the new one gets another name.
	Asks    bool
	Replace []string
	// Released are the full paths, after Release.
	Released []string

	root, work     *os.Root
	path, name     string          // of the folder, and of the hidden one in it
	earlier        map[string]bool // files of an earlier try that this one hasn't touched
	files, folders []Item
	mode           fs.FileMode // that files get here
}

// Spare stays free on the disk, whatever comes.
const Spare = 1 << 30

// Arrive opens the folder that the person has chosen, or a waiting folder of our own. With the same
// key it finds what has come in an earlier try.
func Arrive(folder string, key text.ID) (*Arriving, error) {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, plain(err)
	}
	return ArriveIn(root, folder, key)
}

// ArriveIn is Arrive for a folder that is open already.
func ArriveIn(root *os.Root, folder string, key text.ID) (_ *Arriving, err error) {
	a := &Arriving{root: root, path: folder, name: PartName(key), earlier: map[string]bool{}}
	defer func() {
		if err != nil {
			a.Close()
			err = plain(err)
		}
	}()
	if err = a.root.Mkdir(a.name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	if a.work, err = a.root.OpenRoot(a.name); err != nil {
		return nil, err
	}
	list, err := fs.ReadDir(a.work.FS(), ".")
	if err != nil {
		return nil, err
	}
	for _, e := range list {
		if n, bad := strconv.Atoi(e.Name()); bad == nil && n > 0 && e.Type().IsRegular() {
			a.earlier[e.Name()] = true
		} else if err = a.work.RemoveAll(e.Name()); err != nil { // of one that ended while it got its names
			return nil, err
		}
	}
	probe, err := a.work.OpenFile("0", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	i, err := probe.Stat()
	if err = errors.Join(err, probe.Close(), a.work.Remove("0")); err != nil {
		return nil, err
	}
	a.mode = i.Mode().Perm()
	return a, nil
}

// PartName is the hidden folder in which a copy arrives, also on a Linux server.
func PartName(key text.ID) string { return ".pi-" + key.String() + ".part" }

func (a *Arriving) Room(bytes uint64) error {
	free, err := freeSpace(a.path)
	if err != nil {
		return err
	}
	if free < Spare || free-Spare < bytes {
		return &Stop{WhyFull, fmt.Sprintf("%d bytes are free", free)}
	}
	return nil
}

// Folder is made only when everything is there.
func (a *Arriving) Folder(p string) error {
	a.folders = append(a.folders, Item{Path: p, Folder: true})
	return nil
}

func (a *Arriving) File(i Item) (Part, error) {
	a.files = append(a.files, i)
	name, flag := strconv.Itoa(len(a.files)), os.O_RDWR|os.O_CREATE|os.O_EXCL
	if a.earlier[name] {
		if err := a.opens(name); err != nil {
			return nil, plain(err)
		}
		flag = os.O_RDWR
		delete(a.earlier, name)
	}
	f, err := a.work.OpenFile(name, flag, 0o644)
	if err != nil {
		return nil, plain(err)
	}
	if err = setMark(f); err == nil && a.Shut { // before anything is in it, and long before it has its name
		err = shut(f)
	}
	if err != nil {
		f.Close()
		return nil, plain(err)
	}
	return part{f}, nil
}

func (a *Arriving) opens(name string) error { return open(a.work, name, a.mode) }

type part struct{ *os.File }

// Mark is for a file that comes another way: one that somebody saves from the page of a device.
func Mark(f *os.File) error { return setMark(f) }

func (p part) Write(b []byte) (int, error) {
	n, err := p.File.Write(b)
	return n, plain(err)
}

func (p part) Restart() error {
	_, err := p.Seek(0, io.SeekStart)
	return plain(errors.Join(p.Truncate(0), err))
}

func (p part) Close() error { return plain(p.File.Close()) }

var releasing sync.Mutex // two sessions into the same folder

func (a *Arriving) Release(names []string) (string, error) {
	releasing.Lock()
	defer releasing.Unlock()
	for p := range a.earlier { // perhaps only half of it, and now it isn't one of the files any more
		if err := a.work.Remove(p); err != nil {
			return "", plain(err)
		}
	}
	if a.Asks { // before anything has its name
		if err := a.Free(names); err != nil {
			return "", err
		}
	}
	if err := a.build(); err != nil {
		return "", plain(err)
	}
	for _, n := range names {
		to, err := a.free(n)
		if err == nil {
			err = a.root.Rename(path.Join(a.name, built, n), to)
		}
		if err != nil {
			return "", plain(err)
		}
		a.Released = append(a.Released, filepath.Join(a.path, to))
	}
	a.Discard()
	return "", nil
}

const built = "+" // no number

// build gives everything its place and name, still within the hidden folder.
func (a *Arriving) build() error {
	if err := a.work.Mkdir(built, 0o755); err != nil {
		return err
	}
	for _, i := range a.folders {
		p := path.Join(built, i.Path)
		if err := a.work.Mkdir(p, 0o755); err != nil {
			return err
		}
		if marksFolders {
			f, err := a.work.Open(p)
			if err != nil {
				return err
			}
			if err = errors.Join(setMark(f), f.Close()); err != nil {
				return err
			}
		}
	}
	for n, i := range a.files {
		name, to := strconv.Itoa(n+1), path.Join(built, i.Path)
		if a.Shut {
			if err := a.opens(name); err != nil {
				return err
			}
		}
		if t := time.Unix(int64(i.Time), 0); i.Time > 0 && t.Before(time.Now()) {
			_ = a.work.Chtimes(name, t, t)
		}
		if _, err := a.work.Lstat(to); err == nil { // this disk takes its name for another one
			return &Stop{WhyName, i.Path}
		}
		if err := a.work.Rename(name, to); err != nil {
			return err
		}
	}
	return nil
}

// keepHalf is how long half a copy waits for the rest, in a folder of ours in which each copy has one of its own.
// One that is complete goes with the next copy after keep: Explorer may still be busy with it.
const (
	keepHalf = 24 * time.Hour
	keep     = time.Hour
)

// Tidy deletes from such a folder what nobody needs any more, and says how many bytes are left in it.
func Tidy(folder string) (left uint64) {
	list, _ := os.ReadDir(folder)
	for _, e := range list {
		i, err := e.Info()
		if err != nil || !e.IsDir() {
			continue
		}
		own, long := filepath.Join(folder, e.Name()), keep
		if half, _ := filepath.Glob(filepath.Join(own, ".pi-*")); half != nil {
			long = keepHalf
		}
		if time.Since(i.ModTime()) > long {
			_ = os.RemoveAll(own)
		}
		_ = filepath.WalkDir(own, func(_ string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				if i, e := d.Info(); e == nil {
					left += uint64(i.Size())
				}
			}
			return nil
		})
	}
	return left
}

// Empty: nothing of an earlier try lies here.
func (a *Arriving) Empty() bool { return len(a.earlier) == 0 }

// Free says no if one of these names is taken, and nobody has said that it may go.
func (a *Arriving) Free(names []string) error {
	for _, n := range names {
		i, err := a.root.Lstat(n)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return plain(err)
		}
		if !i.Mode().IsRegular() || !slices.Contains(a.Replace, n) || slices.ContainsFunc(a.folders, func(f Item) bool { return f.Path == n }) {
			return &Stop{WhyExists, n}
		}
	}
	return nil
}

// free is a name that nothing has yet. As browsers do, a second report.pdf becomes report (2).pdf.
func (a *Arriving) free(name string) (string, error) {
	if a.Asks {
		return name, a.Free([]string{name})
	}
	try, end := name, path.Ext(name)
	if i, err := a.work.Stat(path.Join(built, name)); err != nil || i.IsDir() {
		end = ""
	}
	for n := 2; ; n++ {
		if _, err := a.root.Lstat(try); errors.Is(err, fs.ErrNotExist) {
			return try, nil
		} else if err != nil {
			return "", err
		}
		if n > 99 {
			return "", &Stop{WhyExists, name}
		}
		try = fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(name, end), n, end)
	}
}

func (a *Arriving) Discard() {
	if a.work != nil {
		_ = a.work.Close()
	}
	if a.root != nil {
		_ = a.root.RemoveAll(a.name)
	}
	a.work = nil
}

func (a *Arriving) Close() error {
	for _, r := range []*os.Root{a.work, a.root} {
		if r != nil {
			_ = r.Close()
		}
	}
	return nil
}

// Plain is for whoever opens files himself beside Chosen and Arriving.
func Plain(err error) error { return plain(err) }

// plain gives an error of the disk one of our words. The rest of it is only for this computer: it
// has names of folders in it.
func plain(err error) error {
	if _, ok := errors.AsType[*Stop](err); err == nil || ok || errors.Is(err, io.EOF) {
		return err
	}
	is := func(e error) bool { return errors.Is(err, e) }
	switch {
	case slices.ContainsFunc(diskFull, is):
		return &Stop{WhyFull, ""}
	case slices.ContainsFunc(inUse, is):
		return &Stop{WhyInUse, ""}
	case errors.Is(err, fs.ErrNotExist):
		return &Stop{WhyNotFound, ""}
	case errors.Is(err, fs.ErrPermission):
		return &Stop{WhyDenied, ""}
	case errors.Is(err, fs.ErrExist):
		return &Stop{WhyExists, ""}
	}
	return &Stop{WhyError, "the disk has reported an error"}
}
