// Package fakeeset plays ESET's programs odscan, lslog, upd and lic, for tests on machines without ESET. Nothing of ESET is in it, and it knows only the
// harmless test virus. A program with this package becomes one of them when it is started by that name (Install). What they do stands in the file "does":
//
//	(empty)        looks into files and ZIP files up to 10 deep, like the real one as far as its manual says
//	50, 100, 7 ... always ends with this code, whatever is in the files
//	hides          a threat beside a file with a password gives 10, and only the log names it
//	unsaid         always 10, and it doesn't say where its log is
//	unread         always 10, and the log can't be read
//	hangs, slow    for ever, or for a second
//	crashes        ends by a signal
//	deletes        takes a threat away, as real-time protection does, and says 0. cleans: puts another file in its place
//	old, undated   what upd says about the virus data
package fakeeset

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var virus = strings.ReplaceAll("EICAR-#STANDARD-#ANTIVIRUS-#TEST-FILE", "#", "")

var programs = map[string]func(root string, args []string) int{"odscan": odscan, "lslog": lslog, "upd": upd, "lic": lic}

func init() {
	name := filepath.Base(os.Args[0])
	if f := programs[name]; f != nil {
		os.Exit(f(filepath.Dir(filepath.Dir(os.Args[0])), os.Args[1:]))
	}
}

// Install puts the programs into this folder, as links to the one that runs.
func Install(root string) error {
	me, err := os.Executable()
	err = errors.Join(err, os.MkdirAll(filepath.Join(root, "bin"), 0o755), os.MkdirAll(filepath.Join(root, "sbin"), 0o755), os.MkdirAll(filepath.Join(root, "scans"), 0o777), os.Chmod(filepath.Join(root, "scans"), 0o777))
	for _, p := range []string{"bin/odscan", "bin/lslog", "bin/upd", "sbin/lic"} {
		err = errors.Join(err, os.Symlink(me, filepath.Join(root, p)))
	}
	return errors.Join(err, Does(root, ""))
}

func Does(root, what string) error {
	return os.WriteFile(filepath.Join(root, "does"), []byte(what), 0o644)
}

func does(root string) string {
	b, _ := os.ReadFile(filepath.Join(root, "does"))
	return strings.TrimSpace(string(b))
}

// Running are the scans that go on within ESET.
func Running(root string) []string {
	list, _ := filepath.Glob(filepath.Join(root, "scans", "*.runs"))
	return list
}

func odscan(root string, args []string) int {
	var paths []string
	scans := false
	for _, a := range args {
		word, value, _ := strings.Cut(a, "=")
		switch word {
		case "--stop":
			_ = os.WriteFile(filepath.Join(root, "scans", value+".stopped"), nil, 0o644)
			if os.Remove(filepath.Join(root, "scans", value+".runs")) != nil {
				return 100
			}
			return 0
		case "--list":
			for _, r := range Running(root) {
				fmt.Println(strings.TrimSuffix(filepath.Base(r), ".runs"), "running")
			}
			return 0
		case "--list-profiles":
			fmt.Print("@Smart scan\n@In-depth scan\nProIdentity\n")
			return 0
		case "--profile":
			if value != "ProIdentity" && !strings.HasPrefix(value, "@") {
				fmt.Println("unknown profile")
				return 100
			}
		case "--scan":
			scans = true
		case "--readonly", "--ignore-exclusions", "--show-scan-info":
		default:
			if !filepath.IsAbs(a) {
				return 100
			}
			paths = append(paths, a)
		}
	}
	if !scans || len(paths) == 0 {
		return 100
	}
	what, id := does(root), strconv.Itoa(os.Getpid())
	runs := filepath.Join(root, "scans", id+".runs")
	if err := os.WriteFile(runs, nil, 0o644); err != nil {
		return 100
	}
	if what != "unsaid" {
		fmt.Printf("session_id: %s\nlog_name: ods-%s.dat\n", id, id)
	}
	switch what {
	case "hangs":
		time.Sleep(time.Hour)
	case "crashes":
		me, _ := os.FindProcess(os.Getpid())
		_ = me.Kill()
		time.Sleep(time.Hour)
	case "slow":
		time.Sleep(time.Second)
	}
	defer os.Remove(runs)
	var found, not []string
	for _, p := range paths {
		err := filepath.WalkDir(p, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				not = append(not, p)
				return nil
			}
			threat, part := Look(b)
			if threat {
				found = append(found, p)
			}
			if part {
				not = append(not, p)
			}
			return nil
		})
		if err != nil {
			fmt.Println(err)
			return 100
		}
	}
	_ = os.WriteFile(filepath.Join(root, "scans", "ods-"+id+".dat"), []byte(strings.Join(found, "\n")), 0o644)
	if code, err := strconv.Atoi(what); err == nil {
		return code
	}
	switch {
	case what == "unsaid" || what == "unread":
		return 10
	case what == "deletes" || what == "cleans":
		for _, p := range found {
			_ = os.Remove(p)
			if what == "cleans" {
				_ = os.WriteFile(p, []byte("cleaned"), 0o644)
			}
		}
		return 0
	case what == "hides" && len(not) > 0:
		return 10
	case len(found) > 0:
		return 50
	case len(not) > 0:
		return 10
	}
	return 0
}

// Look says whether the test virus is in these bytes, and whether there is something into which nobody can look.
func Look(b []byte) (threat, part bool) { return look(b, 0) }

func look(b []byte, depth int) (threat, part bool) {
	if bytes.Contains(b, []byte(virus)) {
		return true, false
	}
	if !bytes.HasPrefix(b, []byte("PK")) {
		return false, false
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || depth == 10 {
		return false, true
	}
	for _, f := range z.File {
		r, err := f.Open()
		if f.Flags&1 != 0 || err != nil {
			part = true
			continue
		}
		b, err := io.ReadAll(r)
		if err != nil {
			part = true
		}
		t, p := look(b, depth+1)
		threat, part = threat || t, part || p
	}
	return threat, part
}

func lslog(root string, args []string) int {
	for _, a := range args {
		if name, ok := strings.CutPrefix(a, "--ods-detections="); ok {
			b, err := os.ReadFile(filepath.Join(root, "scans", filepath.Base(name)))
			if err != nil || does(root) == "unread" {
				return 1
			}
			fmt.Println("Time,Scanner,Object,Detection,Action")
			for p := range strings.Lines(string(b)) {
				fmt.Printf("now,On-demand scanner,%s,Eicar,\n", strings.TrimSpace(p))
			}
		}
	}
	return 0
}

func upd(root string, _ []string) int {
	at := time.Now()
	switch does(root) {
	case "old":
		at = at.Add(-10 * 24 * time.Hour)
	case "undated":
		fmt.Println("EM002 Detection engine 30000")
		return 0
	}
	fmt.Printf("EM000 Update module 1100 (20260101)\nEM002 Detection engine 30000 (%s)\nEM003 Archive support module 1300 (20260101)\n", at.UTC().Format("20060102"))
	return 0
}

func lic(string, []string) int { fmt.Println("activated"); return 0 }
