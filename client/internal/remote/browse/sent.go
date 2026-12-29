package browse

import (
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"

	"proidentity/remote/files"
)

// Files that a page gets from this computer. However they come into it, chosen, dropped or pasted, the page sends them as the body of a request, and that
// comes through here unencrypted. So the request waits until a scanner has looked at each file in it.

// Sent is a file in a request.
type Sent struct {
	Name string // as the page calls it. Only files.CheckName says whether anybody can read it safely
	Size uint64
	Open func() (io.ReadCloser, error)
}

// talk are the kinds of a body with which pages talk to their devices. What a page sends so as a file isn't recognised as one.
var talk = []string{"application/x-www-form-urlencoded", "application/json", "application/xml", "text/xml", "text/plain"}

// carries says whether a request may have a file in it.
func carries(r *http.Request) (parts, ok bool) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return false, false
	}
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if kind == "multipart/form-data" {
		return true, true
	}
	for _, t := range talk {
		if kind == t || strings.HasSuffix(kind, "+json") || strings.HasSuffix(kind, "+xml") {
			return false, false
		}
	}
	return false, true
}

// holds keeps the body of a request in a file, has everything in it checked, and gives it back. The result ends it.
func (p *Proxy) holds(r *http.Request, parts bool) (over func(), err error) {
	f, err := os.CreateTemp(p.Folder, "sent-")
	if err != nil {
		return nil, err
	}
	end := func() { f.Close(); os.Remove(f.Name()) }
	defer func() {
		if err != nil {
			end()
		}
	}()
	size, err := io.Copy(f, r.Body)
	if err != nil {
		return nil, err
	}
	all := io.NewSectionReader(f, 0, size)
	list := []Sent{{Name: nameOf(path.Base(r.URL.Path)), Size: uint64(size), Open: func() (io.ReadCloser, error) { return io.NopCloser(io.NewSectionReader(f, 0, size)), nil }}}
	if parts {
		_, param, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if list, err = inParts(all, param["boundary"]); err != nil {
			return nil, err
		}
	}
	if len(list) > 0 {
		if err := p.Sends(r.Context(), list); err != nil {
			return nil, err
		}
	}
	r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(io.NewSectionReader(f, 0, size)), size, nil
	return end, nil
}

// inParts finds the files of a form. Fields without the name of a file are none.
func inParts(all *io.SectionReader, boundary string) (list []Sent, err error) {
	part := func(n int) (*multipart.Part, error) {
		m := multipart.NewReader(io.NewSectionReader(all, 0, all.Size()), boundary)
		for ; ; n-- {
			if x, err := m.NextRawPart(); err != nil || n == 0 {
				return x, err
			}
		}
	}
	m := multipart.NewReader(io.NewSectionReader(all, 0, all.Size()), boundary)
	for n := 0; ; n++ {
		x, err := m.NextRawPart()
		if errors.Is(err, io.EOF) {
			return list, nil
		} else if err != nil {
			return nil, err
		}
		size, err := io.Copy(io.Discard, x)
		if err != nil {
			return nil, err
		}
		_, param, _ := mime.ParseMediaType(x.Header.Get("Content-Disposition"))
		if _, file := param["filename"]; !file && x.Header.Get("Content-Type") == "" || size == 0 {
			continue
		}
		if len(list) == files.MaxNames {
			return nil, &files.Stop{Why: files.WhyTooMany}
		}
		list = append(list, Sent{Name: nameOf(param["filename"]), Size: uint64(size), Open: func() (io.ReadCloser, error) { return part(n) }})
	}
}

// nameOf is a name for the recording and for the list in the app.
func nameOf(name string) string {
	name = path.Base(strings.ReplaceAll(name, `\`, "/"))
	if u, err := url.PathUnescape(name); err == nil {
		name = u
	}
	if files.CheckName(name) != nil {
		return "upload"
	}
	return name
}

// refuses is what the page gets instead of an answer of its device.
func refuses(w http.ResponseWriter, sentence string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintf(w, notice, html.EscapeString(sentence))
}

const notice = `<!DOCTYPE html><body style="font:15px -apple-system,'Segoe UI',sans-serif;margin:18vh auto;max-width:30em;text-align:center;color:#57606a">%s`
