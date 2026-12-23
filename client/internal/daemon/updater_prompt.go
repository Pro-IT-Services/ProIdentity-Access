package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sort"
	"time"

	"wg-client/internal/ipc"
	"wg-client/internal/update"
)

// The service checks for updates on its own every CheckInterval, asking the
// management servers the users' apps use, and makes sure every signed-in user
// sees the prompt: running apps get the update.state event and bring their
// window forward; for users without the app open, the service starts it in
// their session (once per version per boot). "Later" is remembered per user.

const prefsFile = "update-prefs.json"

type updatePrefs struct {
	// Source is the single one for everyone that versions up to 0.7.36 kept.
	Source  string                  `json:"source,omitempty"`
	Sources map[string]updateSource `json:"sources,omitempty"`
	Snoozes map[string]snooze       `json:"snoozes"`
}

// updateSource is a management server that has served a signed update. There's
// one per user: anyone can copy the current signed manifest to a server of their
// own, and with a single one for all that would stop this computer finding
// updates.
type updateSource struct {
	URL  string    `json:"url"`
	Used time.Time `json:"used"`
}

const (
	sharedSource  = "" // whose Source is, after an upgrade
	maxSources    = 64 // users remembered
	maxAskSources = 8  // servers asked in one check
)

// Run checks for updates periodically until stop is closed.
func (u *Updater) Run(stop <-chan struct{}) {
	if !updatesSupported {
		return
	}
	timer := time.NewTimer(2 * time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-stop:
			return
		case <-timer.C:
			u.periodicCheck()
			timer.Reset(CheckInterval)
		}
	}
}

func (u *Updater) periodicCheck() {
	if u.installing() {
		return
	}
	// The newest update any of the servers has. One that doesn't answer, or
	// answers with something old, doesn't hide what the others have.
	var newest *update.Manifest
	var from, latest string
	answered := false
	silent := map[string]bool{}
	for _, source := range u.sourcesToAsk() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		m, err := u.fetchManifest(ctx, source)
		cancel()
		switch {
		case err == nil:
			if newest == nil || update.Newer(m.Version, newest.Version) {
				newest, from = m, source
			}
		case errors.Is(err, errNoUpdatePublished):
			answered = true
		case errors.Is(err, errNotNewer):
			answered = true
			if update.Newer(m.Version, latest) {
				latest = m.Version
			}
		default:
			silent[source] = true
			log.Printf("update: periodic check: %v", err)
		}
	}
	st := ipc.UpdateState{State: "up_to_date", LatestVersion: latest}
	if newest != nil {
		st = u.available(newest)
	} else if !answered {
		return
	}

	u.mu.Lock()
	// Leave an install's progress alone, and also an update whose own server didn't
	// answer this time, unless there's a newer one.
	if u.busy || (u.offered != nil && silent[u.offered.url] && u.keepOffer(st, from)) {
		u.mu.Unlock()
		return
	}
	st = u.found(st, from)
	u.mu.Unlock()
	u.send(st, "")
	if st.State == "available" {
		u.promptUsers(&st)
	}
}

func (u *Updater) installing() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.busy
}

// sourcesToAsk lists the users' servers, each once, the last used first.
func (u *Updater) sourcesToAsk() []string {
	u.mu.Lock()
	all := make([]updateSource, 0, len(u.sources))
	for _, s := range u.sources {
		all = append(all, s)
	}
	u.mu.Unlock()
	sort.Slice(all, func(i, j int) bool { return all[i].Used.After(all[j].Used) })
	var urls []string
	seen := map[string]bool{}
	for _, s := range all {
		if !seen[s.URL] && len(urls) < maxAskSources {
			seen[s.URL] = true
			urls = append(urls, s.URL)
		}
	}
	return urls
}

// promptUsers opens the app for signed-in users who don't have it running and
// haven't chosen "Later" for this version. Running apps already got the event.
func (u *Updater) promptUsers(st *ipc.UpdateState) {
	connected := map[string]bool{}
	for _, p := range u.principals() {
		connected[p.UserID] = true
	}
	for _, user := range u.activeUsers() {
		if connected[user] || (!st.Mandatory && u.snoozed(user, st.LatestVersion)) {
			continue
		}
		u.mu.Lock()
		already := u.opened[user] == st.LatestVersion
		u.opened[user] = st.LatestVersion
		u.mu.Unlock()
		if already {
			continue
		}
		log.Printf("update: opening the app for %s to offer %s", user, st.LatestVersion)
		go u.openApp([]string{user})
	}
}

// SnoozeUpdate implements ipc.UpdateHandler ("Later").
func (u *Updater) SnoozeUpdate(p ipc.Principal, version string) error {
	if !p.Valid() || version == "" {
		return nil
	}
	u.mu.Lock()
	u.snoozes[p.UserID] = snooze{Version: version, Until: time.Now().Add(SnoozeDuration)}
	u.mu.Unlock()
	u.savePrefs()
	return nil
}

func (u *Updater) snoozed(userID, version string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	s, ok := u.snoozes[userID]
	return ok && s.Version == version && time.Now().Before(s.Until)
}

// appUsers lists users whose app should reopen after an install: everyone
// with the app connected, plus whoever asked for the update.
func (u *Updater) appUsers(requester ipc.Principal) []ipc.Principal {
	seen := map[string]bool{}
	var out []ipc.Principal
	add := func(p ipc.Principal) {
		if p.Valid() && !seen[p.UserID] {
			seen[p.UserID] = true
			out = append(out, p)
		}
	}
	add(requester)
	for _, p := range u.principals() {
		add(p)
	}
	return out
}

func (u *Updater) rememberSource(p ipc.Principal, serverURL string) {
	parsed, err := parseServerURL(serverURL)
	if err != nil || !p.Valid() {
		return
	}
	src, now := parsed.String(), time.Now()
	u.mu.Lock()
	old := u.sources[p.UserID]
	changed := old.URL != src || now.Sub(old.Used) > 24*time.Hour
	if changed {
		u.sources[p.UserID] = updateSource{URL: src, Used: now}
	}
	if s, ok := u.sources[sharedSource]; ok && s.URL == src {
		delete(u.sources, sharedSource) // now somebody's own
		changed = true
	}
	for len(u.sources) > maxSources {
		oldest := p.UserID
		for user, s := range u.sources {
			if s.Used.Before(u.sources[oldest].Used) {
				oldest = user
			}
		}
		delete(u.sources, oldest)
	}
	u.mu.Unlock()
	if changed {
		u.savePrefs()
	}
}

func (u *Updater) loadPrefs() {
	data, err := os.ReadFile(filepath.Join(u.dir, prefsFile))
	if err != nil {
		return
	}
	var p updatePrefs
	if json.Unmarshal(data, &p) != nil {
		return
	}
	for user, s := range p.Sources {
		if _, err := parseServerURL(s.URL); err == nil {
			u.sources[user] = s
		}
	}
	if _, err := parseServerURL(p.Source); err == nil && len(p.Sources) == 0 {
		u.sources[sharedSource] = updateSource{URL: p.Source}
	}
	for user, s := range p.Snoozes {
		if time.Now().Before(s.Until) {
			u.snoozes[user] = s
		}
	}
}

func (u *Updater) savePrefs() {
	u.mu.Lock()
	p := updatePrefs{Sources: map[string]updateSource{}, Snoozes: map[string]snooze{}}
	for k, v := range u.sources {
		p.Sources[k] = v
	}
	for k, v := range u.snoozes {
		if time.Now().Before(v.Until) {
			p.Snoozes[k] = v
		}
	}
	u.mu.Unlock()
	if err := u.prepare(u.dir); err != nil {
		log.Printf("update: save preferences: %v", err)
		return
	}
	data, _ := json.MarshalIndent(p, "", "  ")
	if err := os.WriteFile(filepath.Join(u.dir, prefsFile), data, 0o600); err != nil {
		log.Printf("update: save preferences: %v", err)
	}
}
