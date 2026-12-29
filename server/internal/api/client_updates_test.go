package api

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-chi/chi/v5"
	"proidentity/relsig"
)

// updateFolder is client_updates as a release has it: the bridge in the old part,
// the newest version and one before it in the list.
func updateFolder(t *testing.T) fstest.MapFS {
	t.Helper()
	files := fstest.MapFS{}
	for dir, ext := range map[string]string{"windows-amd64": ".msi", "darwin-arm64": ".pkg"} {
		address := func(name string) string { return "/api/v1/client-updates/" + dir + "/" + name }
		var releases []relsig.Entry
		for _, version := range []string{"0.7.42", "0.7.41"} {
			name := "ProIdentity-Access-" + version + ext
			text, err := (&relsig.Release{Label: relsig.AppRelease, System: dir, Version: version, Date: time.Unix(1.8e9, 0), MinOS: "13.0",
				File: name, Size: int64(len(name)), SHA256: strings.Repeat("0", 64)}).Text()
			if err != nil {
				t.Fatal(err)
			}
			files["client_updates/"+dir+"/"+name] = &fstest.MapFile{Data: []byte(name)}
			releases = append(releases, relsig.Entry{Text: text, Sigs: "key x\n", URL: address(name)})
		}
		bridge := "ProIdentity-Access-0.7.40" + ext
		files["client_updates/"+dir+"/"+bridge] = &fstest.MapFile{Data: []byte(bridge)}
		data, err := json.Marshal(map[string]any{"platform": dir, "version": "0.7.40", "filename": bridge, "url": address(bridge),
			"size": len(bridge), "releases": releases})
		if err != nil {
			t.Fatal(err)
		}
		files["client_updates/"+dir+"/latest.json"] = &fstest.MapFile{Data: data}
	}
	return files
}

func getUpdate(files fs.FS, address string) *httptest.ResponseRecorder {
	r := chi.NewRouter()
	u := newClientUpdates(files)
	r.Get("/api/v1/client-updates/{platform}/latest", u.manifest)
	r.Get("/api/v1/client-updates/{platform}/{file}", u.download)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, address, nil))
	return w
}

func TestEveryFileOfTheUpdateFeedComesFromThisServer(t *testing.T) {
	files := updateFolder(t)
	for _, platform := range []string{"windows", "windows-amd64", "darwin-arm64"} { // the first one for apps up to 0.7.0
		w := getUpdate(files, "/api/v1/client-updates/"+platform+"/latest")
		var feed struct {
			URL      string
			Releases []relsig.Entry
		}
		if err := json.Unmarshal(w.Body.Bytes(), &feed); w.Code != http.StatusOK || err != nil || len(feed.Releases) != 2 {
			t.Fatalf("%s: %d %v %s", platform, w.Code, err, w.Body)
		}
		for _, address := range []string{feed.URL, feed.Releases[0].URL, feed.Releases[1].URL} {
			if !strings.HasPrefix(address, "/") || strings.HasPrefix(address, "//") {
				t.Errorf("%s: the address %s leads elsewhere", platform, address)
			}
			name := path.Base(address)
			if w := getUpdate(files, address); w.Code != http.StatusOK || w.Body.String() != name {
				t.Errorf("%s: %d %s", address, w.Code, w.Body)
			}
			if platform == "windows" {
				old := "/api/v1/client-updates/windows/" + name
				if w := getUpdate(files, old); w.Code != http.StatusOK || w.Body.String() != name {
					t.Errorf("%s: %d %s", old, w.Code, w.Body)
				}
			}
		}
	}
}

func TestNoUpdateIsOfferedWhenAFileIsMissing(t *testing.T) {
	for _, version := range []string{"0.7.40", "0.7.41", "0.7.42"} {
		for what, spoil := range map[string]func(files fstest.MapFS, name string){
			"missing": func(files fstest.MapFS, name string) { delete(files, name) },
			"shorter": func(files fstest.MapFS, name string) { files[name] = &fstest.MapFile{Data: []byte("x")} },
		} {
			files := updateFolder(t)
			spoil(files, "client_updates/windows-amd64/ProIdentity-Access-"+version+".msi")
			for _, platform := range []string{"windows", "windows-amd64"} {
				if w := getUpdate(files, "/api/v1/client-updates/"+platform+"/latest"); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "no client update published") {
					t.Errorf("%s of %s: %s gets %d %s", what, version, platform, w.Code, w.Body)
				}
			}
			if w := getUpdate(files, "/api/v1/client-updates/darwin-arm64/latest"); w.Code != http.StatusOK {
				t.Errorf("%s of %s on Windows: the Mac gets %d", what, version, w.Code)
			}
		}
	}
}
