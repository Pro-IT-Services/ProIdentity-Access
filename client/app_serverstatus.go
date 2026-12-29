package main

import (
	"context"
	"errors"
	"log"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"wg-client/internal/managed"
)

// How often the background check talks to the server. The first failure is
// confirmed quickly so a real outage shows within seconds, while a single lost
// request doesn't flash a warning at the user.
const (
	pollEvery        = 10 * time.Second
	pollRetryEvery   = 3 * time.Second
	pollOfflineEvery = 5 * time.Second
	serverDownAfter  = 2 // consecutive failed checks
)

// ServerStatus tells the UI whether the management server can be reached.
type ServerStatus struct {
	Reachable  bool   `json:"reachable"`
	Host       string `json:"host"`
	DownSince  int64  `json:"down_since"`  // unix seconds, 0 while reachable
	HTTPStatus int    `json:"http_status"` // what answered instead, 0 = nothing answered
}

// ManagedServerStatus returns the current state, for the UI to read at start.
func (a *App) ManagedServerStatus() ServerStatus {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	return a.serverStatusLocked()
}

// ManagedCheckServerNow asks the background check to run immediately.
func (a *App) ManagedCheckServerNow() {
	select {
	case a.pollKick <- struct{}{}:
	default:
	}
}

func (a *App) serverStatusLocked() ServerStatus {
	st := ServerStatus{Reachable: a.mServerDownSince.IsZero(), Host: hostOf(a.mSettings.ServerURL), HTTPStatus: a.mServerHTTPStatus}
	if !st.Reachable {
		st.DownSince = a.mServerDownSince.Unix()
	}
	return st
}

func hostOf(serverURL string) string {
	if u, err := url.Parse(serverURL); err == nil && u.Host != "" {
		return u.Host
	}
	return serverURL
}

func (a *App) setServerDown(httpStatus int) {
	a.mMu.Lock()
	wasDown := !a.mServerDownSince.IsZero()
	changed := !wasDown || a.mServerHTTPStatus != httpStatus
	if !wasDown {
		a.mServerDownSince = time.Now()
	}
	a.mServerHTTPStatus = httpStatus
	st := a.serverStatusLocked()
	a.mMu.Unlock()
	if !wasDown {
		log.Printf("management server %s is not available (HTTP status %d)", st.Host, httpStatus)
	}
	if changed && a.ctx != nil {
		runtime.EventsEmit(a.ctx, "server.status", st)
	}
}

func (a *App) setServerUp() {
	a.mMu.Lock()
	wasDown := !a.mServerDownSince.IsZero()
	a.mServerDownSince = time.Time{}
	a.mServerHTTPStatus = 0
	st := a.serverStatusLocked()
	a.mMu.Unlock()
	if !wasDown {
		return
	}
	log.Printf("management server %s is available again", st.Host)
	go a.refreshManagedInfo()
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "server.status", st)
	}
}

// checkServer is one round of the background check. It returns how long to wait
// before the next round, and true when the loop should stop because the session
// has ended. Only an explicit answer from the server ends a session: an outage
// never signs anyone out.
func (a *App) checkServer(ctx context.Context, mc *managed.Client, fails *int) (time.Duration, bool) {
	refreshed, err := mc.CheckAuth()
	a.mMu.Lock()
	current := ctx.Err() == nil && a.mClient == mc
	if current && refreshed != "" {
		a.mSettings.Token = refreshed
		if err := a.mSettings.Save(); err != nil {
			log.Printf("poll: persist refreshed token: %v", err)
		}
	}
	a.mMu.Unlock()
	if !current { // an answer about an earlier sign-in, maybe on another server
		return 0, true
	}
	if err != nil {
		if handled := a.handleManagedAuthError(mc, err); handled != nil {
			return 0, true
		}
		var unavailable *managed.UnavailableError
		if errors.As(err, &unavailable) {
			*fails++
			log.Printf("poll: server check failed (%d in a row): %v", *fails, err)
			if *fails < serverDownAfter {
				return pollRetryEvery, false
			}
			a.setServerDown(unavailable.Status)
			return pollOfflineEvery, false
		}
		// The server answered, just not with what we asked for.
		log.Printf("poll: server check: %v", err)
		*fails = 0
		a.setServerUp()
		return pollEvery, false
	}
	*fails = 0
	a.setServerUp()

	// While the account must be set up, everything but the setup calls is
	// refused; the wizard is open, so don't keep asking.
	a.mMu.Lock()
	setupPending := a.mSetupPending
	a.mMu.Unlock()
	if setupPending {
		return pollEvery, false
	}

	if err := a.syncServerConfigs(mc); err != nil {
		if handled := a.handleManagedAuthError(mc, err); handled != nil {
			return 0, true
		}
		log.Printf("poll: sync error: %v", err)
	}
	// Notify the frontend so it can refresh the server list.
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "servers.changed")
	}
	return pollEvery, false
}

// keepaliveEndsSession reports whether a failed keepalive means the session is
// over. Only the server saying it no longer exists does. While the server can't
// be reached the tunnel keeps working, so it must not be torn down; if the
// session expires meanwhile, the server says so once it is back.
func keepaliveEndsSession(err error) bool {
	var apiErr *managed.APIError
	return errors.As(err, &apiErr) && apiErr.Status == 404
}

// serverErr replaces a raw network error with a sentence the user can act on,
// and has the background check look at the server right away, so the warning
// appears together with the failed action. Other errors pass through.
func (a *App) serverErr(err error) error {
	a.mMu.Lock()
	serverURL := a.mSettings.ServerURL
	a.mMu.Unlock()
	if managed.IsUnavailable(err) {
		a.ManagedCheckServerNow()
	}
	return friendlyServerErr(err, serverURL)
}

func friendlyServerErr(err error, serverURL string) error {
	if own := (*managed.OwnCertificateError)(nil); errors.As(err, &own) {
		return own
	}
	var unavailable *managed.UnavailableError
	if !errors.As(err, &unavailable) {
		return err
	}
	host := hostOf(serverURL)
	if unavailable.Status == 0 {
		return errors.New(strings.ReplaceAll(tr("err.serverUnreachable"), "{host}", host))
	}
	// Its own reason is meant for people ("ProIdentity can't be reached right
	// now"). Internal errors all have this one text, which says nothing.
	if m := unavailable.Message; m != "" && m != "internal server error" {
		return errors.New(m)
	}
	return errors.New(strings.NewReplacer("{host}", host, "{status}", strconv.Itoa(unavailable.Status)).Replace(tr("err.serverProblem")))
}
