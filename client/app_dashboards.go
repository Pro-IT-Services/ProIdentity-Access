package main

import (
	"errors"
	"fmt"
	"log"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"wg-client/internal/dashboard"
	"wg-client/internal/managed"
)

// Dashboards built by the admin: tiles (links, launchers), headings and notes,
// plus sections for the resources and bundles the person reaches. See
// docs/dashboards-api.md in the server repository.

// DashboardsResult is the dashboards reply as the frontend gets it.
type DashboardsResult struct {
	Dashboards []managed.Dashboard `json:"dashboards"`
	Images     map[string]string   `json:"images"`
	Servers    map[string]string   `json:"servers"`
	Version    string              `json:"version"`
	// Unchanged: the version is the one the frontend already has; the rest is
	// left out so nothing is re-rendered.
	Unchanged bool `json:"unchanged"`
	// Stale: the server couldn't be asked; this is the last reply kept on
	// disk and may be out of date.
	Stale     bool  `json:"stale"`
	FetchedAt int64 `json:"fetched_at"` // unix seconds of the reply
}

// DashboardOpenResult says what opening a tile did.
type DashboardOpenResult struct {
	Opened bool `json:"opened"`
	// NeedsConfirm: a launcher the person hasn't confirmed yet. Ask them,
	// showing Target, then call again with confirmed = true.
	NeedsConfirm bool   `json:"needs_confirm"`
	Target       string `json:"target,omitempty"`
	// Host: the other computer the target is on, for a network share.
	Host string `json:"host,omitempty"`
}

// openWithOS is a variable so tests don't open anything.
var openWithOS = dashboard.OpenWithOS

func dashboardsResult(d *managed.Dashboards, knownVersion string, stale bool, fetchedAt int64) *DashboardsResult {
	r := &DashboardsResult{Version: d.Version, Stale: stale, FetchedAt: fetchedAt}
	if knownVersion != "" && d.Version == knownVersion {
		r.Unchanged = true
		return r
	}
	r.Dashboards, r.Images, r.Servers = d.Dashboards, d.Images, d.Servers
	if r.Dashboards == nil {
		r.Dashboards = []managed.Dashboard{}
	}
	return r
}

// ManagedGetDashboards fetches the signed-in person's dashboards. When the
// server can't be reached it returns the last reply kept for this account,
// marked stale. knownVersion is the version the frontend shows; when it is
// still current the reply says Unchanged and carries nothing else.
func (a *App) ManagedGetDashboards(knownVersion string) (*DashboardsResult, error) {
	a.mMu.Lock()
	mc := a.mClient
	serverURL, username := a.mSettings.ServerURL, a.mSettings.Username
	signedIn := a.mSettings.Token != "" && !a.mSetupPending
	a.mMu.Unlock()

	empty := &DashboardsResult{Dashboards: []managed.Dashboard{}}
	if mc == nil || !signedIn || username == "" {
		return empty, nil
	}

	reply, err := mc.GetDashboards()
	if err != nil {
		if handled := a.handleManagedAuthError(mc, err); handled != nil {
			return nil, handled
		}
		if managed.IsSetupRequired(err) {
			return nil, err
		}
		cached := a.dashStore.Load(serverURL, username)
		if cached.Reply != nil {
			a.mMu.Lock()
			defer a.mMu.Unlock()
			if a.mClient != mc {
				return empty, nil
			}
			a.mDashboards = cached.Reply
			return dashboardsResult(cached.Reply, knownVersion, true, cached.FetchedAt), nil
		}
		return nil, a.serverErr(err)
	}

	a.mMu.Lock()
	// Signed out (or someone else signed in) while the request ran: drop it.
	if a.mClient != mc || a.mSettings.Username != username {
		a.mMu.Unlock()
		return empty, nil
	}
	a.mDashboards = reply
	a.mMu.Unlock()
	if err := a.dashStore.SaveReply(serverURL, username, reply); err != nil {
		log.Printf("dashboards: cache: %v", err)
	}
	return dashboardsResult(reply, knownVersion, false, 0), nil
}

// DashboardOpen opens a tile of the current dashboards by its id: a link in
// the system browser, a launcher with the OS default handler (never a shell).
// The address is taken from the dashboards reply, not from the frontend, and
// checked again here. A launcher is opened only after the person confirmed
// its exact target once (remembered per item and target for this account):
// until then the result says NeedsConfirm and nothing is opened, unless
// confirmed is true, which records the confirmation.
func (a *App) DashboardOpen(itemID string, confirmed bool) (*DashboardOpenResult, error) {
	a.mMu.Lock()
	d := a.mDashboards
	serverURL, username := a.mSettings.ServerURL, a.mSettings.Username
	signedIn := a.mSettings.Token != "" && !a.mSetupPending
	a.mMu.Unlock()
	if !signedIn || username == "" {
		return nil, errors.New("not signed in")
	}
	if d == nil {
		d = a.dashStore.Load(serverURL, username).Reply
	}
	item, ok := d.FindItem(itemID)
	if !ok {
		return nil, errors.New("this tile is no longer on your dashboard")
	}

	switch item.Kind {
	case dashboard.KindLink:
		u, err := dashboard.ValidateLink(item.URL)
		if err != nil {
			return nil, err
		}
		if dashboard.BrowserSafe(u) && a.ctx != nil {
			runtime.BrowserOpenURL(a.ctx, u)
		} else if err := openWithOS(u); err != nil {
			return nil, err
		}
		return &DashboardOpenResult{Opened: true}, nil

	case dashboard.KindLaunch:
		target, err := dashboard.ValidateLaunch(item.URL)
		if err != nil {
			return nil, err
		}
		if !a.dashStore.IsConfirmed(serverURL, username, item.ID, target) {
			if !confirmed {
				return &DashboardOpenResult{NeedsConfirm: true, Target: target, Host: dashboard.ShareHost(target)}, nil
			}
			if err := a.dashStore.Confirm(serverURL, username, item.ID, target); err != nil {
				log.Printf("dashboards: remember confirmation: %v", err)
			}
		}
		if target, err = dashboard.ResolveLaunch(target); err != nil {
			return nil, err
		}
		if err := openWithOS(target); err != nil {
			return nil, err
		}
		return &DashboardOpenResult{Opened: true}, nil
	}
	return nil, fmt.Errorf("%s items can't be opened", item.Kind)
}

// forgetDashboardsLocked drops the signed-in account's dashboards, in memory
// and on disk (sign-out). Called with mMu held.
func (a *App) forgetDashboardsLocked() {
	a.mDashboards = nil
	a.localNet.Reset() // local network verdicts go with the account too
	if err := a.dashStore.Delete(a.mSettings.ServerURL, a.mSettings.Username); err != nil {
		log.Printf("dashboards: delete cache: %v", err)
	}
}
