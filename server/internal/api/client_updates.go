package api

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"path"
	"strings"

	"github.com/go-chi/chi/v5"
	"proidentity/relsig"
)

// Desktop client installers and their signed manifests in client_updates/<platform>/.
// The release build signs them, tools/installers checks the folder before a build.
// Clients verify the signatures themselves; the server only hosts.
//
//go:embed all:client_updates
var clientUpdateFS embed.FS

// updatePlatforms maps the URL platform segment to its folder and package type.
// "windows" is the path used by clients up to 0.7.0.
var updatePlatforms = map[string]struct{ dir, ext string }{
	"windows":       {"windows-amd64", ".msi"},
	"windows-amd64": {"windows-amd64", ".msi"},
	"darwin-arm64":  {"darwin-arm64", ".pkg"},
	"darwin-amd64":  {"darwin-amd64", ".pkg"},
}

// clientUpdates is what the apps can load from this server.
type clientUpdates struct {
	files fs.FS
	feeds map[string][]byte // latest.json, by folder
}

// newClientUpdates leaves out a feed that names a file this program doesn't have,
// whoever built it: nobody shall get an offer that ends in an error.
func newClientUpdates(files fs.FS) *clientUpdates {
	u := &clientUpdates{files: files, feeds: map[string][]byte{}}
	for platform, p := range updatePlatforms {
		data, err := fs.ReadFile(files, path.Join("client_updates", p.dir, "latest.json"))
		if platform != p.dir || errors.Is(err, fs.ErrNotExist) { // each folder once
			continue
		}
		if err == nil {
			err = u.complete(p.dir, data)
		}
		if err != nil {
			log.Printf("WARNING: no app updates for %s: %v", p.dir, err)
			continue
		}
		u.feeds[p.dir] = data
	}
	return u
}

// complete says whether every file that a feed names is there.
func (u *clientUpdates) complete(dir string, data []byte) error {
	var feed struct {
		FileName string         `json:"filename"`
		Size     int64          `json:"size"`
		Releases []relsig.Entry `json:"releases"`
	}
	if err := json.Unmarshal(data, &feed); err != nil {
		return err
	}
	sizes := map[string]int64{feed.FileName: feed.Size}
	for _, e := range feed.Releases {
		r, err := relsig.ParseRelease(relsig.AppRelease, e.Text)
		if err != nil {
			return err
		}
		sizes[r.File] = r.Size
	}
	for name, size := range sizes {
		info, err := fs.Stat(u.files, path.Join("client_updates", dir, name))
		if err != nil || info.Size() != size {
			return fmt.Errorf("this program was built without %s (see tools/installers)", name)
		}
	}
	return nil
}

func (u *clientUpdates) manifest(w http.ResponseWriter, r *http.Request) {
	p, ok := updatePlatforms[chi.URLParam(r, "platform")]
	if !ok {
		jsonError(w, http.StatusNotFound, "unknown platform")
		return
	}
	data, ok := u.feeds[p.dir]
	if !ok {
		jsonError(w, http.StatusNotFound, "no client update published")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	w.Write(data)
}

func (u *clientUpdates) download(w http.ResponseWriter, r *http.Request) {
	p, ok := updatePlatforms[chi.URLParam(r, "platform")]
	name := chi.URLParam(r, "file")
	if !ok || name == "" || name != path.Base(name) || strings.HasPrefix(name, ".") ||
		!strings.HasSuffix(strings.ToLower(name), p.ext) {
		http.NotFound(w, r)
		return
	}
	file := path.Join("client_updates", p.dir, name)
	if _, err := fs.Stat(u.files, file); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeFileFS(w, r, u.files, file)
}
