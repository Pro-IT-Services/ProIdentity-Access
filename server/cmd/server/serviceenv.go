package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The storage-key commands have to find the same settings as the running service.
// systemd gives the service variables that a person at a shell doesn't have: from
// environment files, and from the unit itself.

// variables are settings from one place, in the way of a systemd environment file.
type variables map[string]string

// serviceVariables returns the variables of the service, the place that counts
// first in front. others are from places that this config's service doesn't read:
// an environment file or a unit that belongs to something else, or is forgotten.
func serviceVariables(cfgPath string) (used, others []variables, err error) {
	beside, err := readEnvFile(filepath.Join(filepath.Dir(cfgPath), "proidentity.env"))
	if err != nil {
		return nil, nil, err
	}
	name := os.Getenv("PROIDENTITY_SERVICE_NAME") // as for the updater
	if name == "" {
		name = "proidentity"
	}
	shown, err := systemctl("show", name+".service", "-p", "Environment", "-p", "EnvironmentFiles", "-p", "ExecStart", "-p", "WorkingDirectory")
	if err != nil {
		return nil, nil, fmt.Errorf("the settings of the service %s can't be read: %w", name, err)
	}
	unit, starts, err := parseUnit(shown)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case !starts:
		return []variables{beside}, nil, nil
	case !unit.runsWith(cfgPath):
		return []variables{beside}, unit.variables, nil
	}
	return unit.variables, []variables{beside}, nil
}

// systemctl is replaced in tests. Without systemd, as in Docker, it says nothing.
var systemctl = func(args ...string) (string, error) {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return "", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", args...).Output()
	return string(out), err
}

type unit struct {
	variables []variables // files in front of what is in the unit, as in systemd
	folder    string      // in which it starts
	arguments []string    // of the program: the config file
}

// parseUnit reads what "systemctl show" says. starts is false for a unit that
// doesn't exist.
func parseUnit(shown string) (u unit, starts bool, err error) {
	u.folder = "/"
	inUnit := variables{}
	for _, line := range strings.Split(shown, "\n") {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch name {
		case "WorkingDirectory":
			if value != "" {
				u.folder = value
			}
		case "Environment":
			for _, word := range quotedWords(value) {
				if name, value, ok := strings.Cut(word, "="); ok {
					inUnit[name] = value
				}
			}
		case "EnvironmentFiles", "EnvironmentFile": // the second one in older versions
			pattern, _, _ := strings.Cut(value, " (ignore_errors=")
			files, _ := filepath.Glob(pattern)
			for _, file := range files {
				v, err := readEnvFile(file)
				if err != nil {
					return unit{}, false, err
				}
				u.variables = append([]variables{v}, u.variables...) // a later one counts more
			}
		case "ExecStart":
			_, args, _ := strings.Cut(value, "argv[]=")
			args, _, _ = strings.Cut(args, " ; ")
			if words := strings.Fields(args); len(words) > 1 {
				u.arguments, starts = words[1:], true
			} else if len(words) == 1 {
				u.arguments, starts = []string{"config.yaml"}, true // as in main
			}
		}
	}
	u.variables = append(u.variables, inUnit)
	return u, starts, nil
}

// runsWith reports whether the service reads this config file. The settings of
// another server must not lead a command to its database.
func (u unit) runsWith(cfgPath string) bool {
	want, err := os.Stat(cfgPath)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(u.arguments, func(file string) bool {
		if !filepath.IsAbs(file) {
			file = filepath.Join(u.folder, file)
		}
		got, err := os.Stat(file)
		return err == nil && os.SameFile(got, want)
	})
}

// quotedWords splits the words of a property. systemctl puts those with special
// characters in double quotes, with a backslash before some of them.
func quotedWords(s string) []string {
	var words []string
	var word strings.Builder
	inWord, inQuotes := false, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			inWord, inQuotes = true, !inQuotes
		case c == '\\' && inQuotes && i+1 < len(s):
			i++
			word.WriteByte(s[i])
		case c == ' ' && !inQuotes:
			if inWord {
				words = append(words, word.String())
			}
			word.Reset()
			inWord = false
		default:
			inWord = true
			word.WriteByte(c)
		}
	}
	if inWord {
		words = append(words, word.String())
	}
	return words
}

// readEnvFile reads a systemd environment file. No file is no error.
func readEnvFile(path string) (variables, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	v := variables{}
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		if name, value, ok := envLine(lines.Text()); ok {
			v[name] = value
		}
	}
	return v, lines.Err()
}

// use sets the variables, except those that are set already.
func (v variables) use() error {
	for name, value := range v {
		if _, set := os.LookupEnv(name); set || !strings.HasPrefix(name, "PROIDENTITY_") {
			continue
		}
		if err := os.Setenv(name, value); err != nil {
			return err
		}
	}
	return nil
}
