package files

import "strings"

// Paths on Windows. In the messages they look as on Linux, as SFTP servers for Windows write them, too: "/C:/Users/anna/Documents", and "/" is
// the list of the drives. So the app needs nothing new, and only the file helper and what people see know the difference.

// OnWindows turns such a path into one for Windows, and refuses whatever could lead somewhere else than it says: shares, devices, a
// second stream of a file, and names that Windows would change by itself. "" is the list of the drives.
func OnWindows(p string) (string, error) {
	if err := CheckThere(p); err != nil {
		return "", err
	}
	if p == "/" {
		return "", nil
	}
	names := strings.Split(p[1:], "/")
	drive := names[0]
	if len(drive) != 2 || drive[1] != ':' || drive[0] < 'A' || drive[0] > 'Z' {
		return "", &Stop{WhyName, p}
	}
	for _, n := range names[1:] {
		if strings.ContainsAny(n, `\:*?"<>|`) || strings.HasSuffix(n, ".") || strings.HasSuffix(n, " ") || isDevice(n) || strings.ContainsFunc(n, func(r rune) bool { return r < ' ' }) {
			return "", &Stop{WhyName, n}
		}
	}
	// The form with \\?\ is taken as it is, also with more than 259 characters.
	return `\\?\` + strings.Join(names, `\`) + map[bool]string{true: `\`}[len(names) == 1], nil
}

// FromWindows is the way back, for the full path that Windows gives for something that is open.
func FromWindows(p string) (string, error) {
	p = strings.TrimSuffix(strings.TrimPrefix(p, `\\?\`), `\`)
	out := "/" + strings.ReplaceAll(p, `\`, "/")
	if _, err := OnWindows(out); err != nil {
		return "", err
	}
	return out, nil
}

// ShownOnWindows is how people read it.
func ShownOnWindows(p string) string {
	p = strings.ReplaceAll(strings.TrimPrefix(p, "/"), "/", `\`)
	if len(p) == 2 {
		p += `\`
	}
	return p
}

// TypedOnWindows is a path that somebody has typed as Windows writes it: "C:\Users", "c:/users" or "Documents\x". One of ours stays as it is.
func TypedOnWindows(p string) string {
	if strings.HasPrefix(p, "/") {
		return p
	}
	p = strings.ReplaceAll(p, `\`, "/")
	if len(p) > 1 && p[1] == ':' {
		p = "/" + strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.TrimSuffix(p, "/")
}
