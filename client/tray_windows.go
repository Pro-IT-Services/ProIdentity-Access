//go:build windows

package main

import (
	"context"
	_ "embed"
	"runtime"
	"sync"

	"fyne.io/systray"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
	"wg-client/internal/ipc"
)

// embed the ICO — LoadImageW on Windows requires ICO format, not PNG.
//
//go:embed build/windows/icon.ico
var trayIconICO []byte

// ── Globals ───────────────────────────────────────────────────────────────────

var (
	trayCtx context.Context
	trayApp *App

	trayRefreshCh = make(chan struct{}, 1)

	trayStartOnce sync.Once
	trayLoopOnce  sync.Once

	trayMenuMu     sync.Mutex
	trayMenuCancel context.CancelFunc

	animMu   sync.Mutex
	animStop chan struct{}
)

// ── Connection state ──────────────────────────────────────────────────────────

func connectionState() string {
	if trayApp == nil || !trayApp.client.IsConnected() {
		return "disconnected"
	}
	_, connected := trayApp.trayManagedClient()
	if len(connected) > 0 {
		return "connected"
	}
	tunnels, _ := trayApp.client.ListTunnels()
	for _, t := range tunnels {
		switch t.Status {
		case ipc.StatusConnected:
			return "connected"
		case ipc.StatusConnecting:
			return "connecting"
		}
	}
	return "disconnected"
}

func setConnectionTooltip(state string) {
	switch state {
	case "connected":
		systray.SetTooltip(tr("tray.tooltip.connected"))
	case "connecting":
		systray.SetTooltip(tr("tray.tooltip.connecting"))
	default:
		systray.SetTooltip("ProIdentity VPN")
	}
}

// ── Tray lifecycle ────────────────────────────────────────────────────────────

func signalTrayRefresh() {
	select {
	case trayRefreshCh <- struct{}{}:
	default:
	}
}

func onTrayReady() {
	systray.SetIcon(trayIconICO)
	systray.SetTooltip("ProIdentity VPN")
	systray.SetOnTapped(showFromTray)
	buildTrayMenu()
	trayLoopOnce.Do(func() {
		go func() {
			for range trayRefreshCh {
				buildTrayMenu()
			}
		}()
	})
}

// ── Menu building ─────────────────────────────────────────────────────────────

func buildTrayMenu() {
	trayMenuMu.Lock()
	defer trayMenuMu.Unlock()

	if trayMenuCancel != nil {
		trayMenuCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	trayMenuCancel = cancel

	state := connectionState()
	setConnectionTooltip(state)
	systray.ResetMenu()
	addBottomItems(ctx)
}

func addBottomItems(ctx context.Context) {
	mShow := systray.AddMenuItem(tr("tray.show"), tr("tray.showWindow"))
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-mShow.ClickedCh:
				showFromTray()
			}
		}
	}()

	systray.AddSeparator()
	mQuit := systray.AddMenuItem(tr("tray.quit"), tr("tray.quitApp"))
	go func() {
		select {
		case <-ctx.Done():
		case <-mQuit.ClickedCh:
			systray.Quit()
			if trayCtx != nil {
				quit(trayCtx)
			}
		}
	}()
}

// showFromTray opens the full app window from the tray icon or its Show
// item. It keeps the size and position the user left the window at.
func showFromTray() {
	if trayCtx == nil {
		return
	}
	wailsruntime.WindowShow(trayCtx)
	wailsruntime.WindowUnminimise(trayCtx)
	wailsruntime.Show(trayCtx)
	// Briefly on top gets the window past the OS focus-steal guard.
	wailsruntime.WindowSetAlwaysOnTop(trayCtx, true)
	wailsruntime.WindowSetAlwaysOnTop(trayCtx, false)
}

// ── App integration ───────────────────────────────────────────────────────────

// setupTray starts the systray on its own OS-locked goroutine so that the
// hidden window and the GetMessage loop live on the same OS thread —
// required for Windows message dispatch to work correctly.
func (a *App) setupTray(ctx context.Context) {
	trayCtx = ctx
	trayApp = a
	trayStartOnce.Do(func() {
		go func() {
			runtime.LockOSThread()
			systray.Run(onTrayReady, nil)
		}()
	})
	signalTrayRefresh()
}

func (a *App) teardownTray() {
	animMu.Lock()
	if animStop != nil {
		close(animStop)
		animStop = nil
	}
	animMu.Unlock()
	systray.Quit()
}
