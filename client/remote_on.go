//go:build remote

// For the pages of old switches (reach.TLS): some sign with SHA-1 or have a negative number in their
// certificate. There only the certificate counts that somebody has confirmed.
//go:debug tlssha1=1
//go:debug x509negativeserial=1

package main

// Every release from 0.8.0 on is built with the tag remote (build.ps1, build.sh). Without it nothing of internal/remote
// and of the server's module remote gets into the app: no other file imports them.
import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	goruntime "runtime"

	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"wg-client/internal/managed"
	"wg-client/internal/remote"
	"wg-client/internal/remote/browse"
	"wg-client/internal/remote/explorer"
	"wg-client/internal/secretstore"
)

// beside, trustOnly and oneKey are only for trying things out, and there is nothing of them in any other build: remote_trial.go.

func init() { // before anything reads the settings
	if beside != "" && goruntime.GOOS == "darwin" {
		managed.DataName, secretstore.KeychainService = beside, "ProIdentity Access ("+beside+")"
	} else if beside != "" {
		os.Setenv("APPDATA", filepath.Join(os.Getenv("APPDATA"), beside))
	}
	if trustOnly != "" {
		b, _ := base64.StdEncoding.DecodeString(trustOnly)
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(b) {
			panic("trustOnly is no certificate")
		}
		x509.SetFallbackRoots(roots)
	}
}

type remotePart struct{ service *remote.Service }

// ranForRemote is for the process that only shows the web page of a device: this program, started by the
// app with a hidden word.
func ranForRemote(args []string) bool {
	if len(args) != 1 || args[0] != browse.Word {
		return false
	}
	browse.Main()
	return true
}

// signedOut doesn't wait: a link that is just being made can take a while.
func (r remotePart) signedOut() {
	if r.service != nil {
		go r.service.SignedOut()
	}
}

func withRemote(a *App, o *options.App) *options.App {
	h := remote.Host{
		Folder: managed.DataDir(),
		SignIn: a.remoteSignIn,
		ChooseFile: func() (string, error) {
			return runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{ShowHiddenFiles: true})
		},
		SaveFile: func(name string) (string, error) {
			return runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{DefaultFilename: name})
		},
		Tell:      func(event string, data any) { runtime.EventsEmit(a.ctx, event, data) },
		Local:     localFolder(),
		Downloads: explorer.Downloads(),
		ChooseFiles: func() ([]string, error) {
			return runtime.OpenMultipleFilesDialog(a.ctx, runtime.OpenDialogOptions{ShowHiddenFiles: true})
		},
		ChooseFolder: func() (string, error) {
			return runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{CanCreateDirectories: true})
		},
		ShowFolder: explorer.Show,
		Clipboard:  explorer.System{},
		Drag:       explorer.Drag,
		Desktop:    remote.StartDesktop,
		OneKey:     oneKey != "" && trustOnly != "",
		InVPN:      func() bool { return len(a.ManagedActiveServers()) > 0 },
		Installed:  remote.AgentHere,
		Install:    remote.InstallAgent,
	}
	h.Pages, _ = fs.Sub(assets, "frontend/dist")
	h.Window, h.OldMac = func(b browse.Begin) (remote.PageWindow, error) { return browse.Open(b) }, goruntime.GOOS == "darwin" && !browse.Possible()
	a.remote.service = remote.New(h)
	// What somebody drops on the window goes from the system to Go. The page hears only how many files.
	o.DragAndDrop = &options.DragAndDrop{EnableFileDrop: true}
	startup := o.OnStartup
	o.OnStartup = func(ctx context.Context) {
		startup(ctx)
		runtime.OnFileDrop(ctx, func(_, _ int, paths []string) { remote.Dropped(a.remote.service, explorer.Dropped(paths)) })
	}
	o.Bind = append(o.Bind, a.remote.service)
	ask := func(ctx context.Context) func(int) {
		return func(n int) { go runtime.EventsEmit(ctx, "remote.leaving", n) }
	}
	if goruntime.GOOS == "darwin" { // the red button hides the window, and only Cmd+Q and "Quit" come here
		o.OnBeforeClose = func(ctx context.Context) (stays bool) {
			return leaving(quitting.Load() || a.remote.service.Connections() == 0, a.remote.service.Connections(), func(n int) {
				runtime.Show(ctx)
				runtime.WindowShow(ctx)
				ask(ctx)(n)
			}, func() {})
		}
	} else {
		o.HideWindowOnClose = false
		o.OnBeforeClose = func(ctx context.Context) (stays bool) {
			return leaving(quitting.Load(), a.remote.service.Connections(), ask(ctx), func() { runtime.WindowHide(ctx) })
		}
	}
	if beside != "" {
		o.Title += " (" + beside + ")"
		o.SingleInstanceLock.UniqueId += "." + beside
		a.client.Dial = func() (net.Conn, error) { return nil, errors.New("this build runs without the service") }
	}
	return o
}

// localFolder is where files wait that lie in the clipboard, for example: not in the folder that
// Windows takes along to other computers.
func localFolder() string {
	p, err := os.UserCacheDir()
	if err != nil {
		p = os.TempDir()
	}
	return filepath.Join(p, "ProIdentity Access", beside)
}

// leaving decides what the X of the window does. The app itself goes on, as without remote
// management, but the person says first what comes of the connections.
func leaving(quits bool, connections int, ask func(int), hide func()) (stays bool) {
	switch {
	case quits:
		return false
	case connections > 0:
		ask(connections)
	default:
		hide()
	}
	return true
}

func (a *App) remoteSignIn() (remote.SignIn, bool) {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	// Without a registered device mClient is nil: every call has to be from this installation.
	if a.mClient == nil || a.mSetupPending {
		return remote.SignIn{}, false
	}
	return remote.SignIn{Address: a.mSettings.ServerURL, Device: a.mSettings.DeviceID, Client: a.mClient}, true
}
