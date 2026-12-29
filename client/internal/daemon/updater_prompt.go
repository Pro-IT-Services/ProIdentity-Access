package daemon

import (
	"context"
	"encoding/json"
	"log"
	"maps"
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
	Source  string                     `json:"source,omitempty"`
	Sources map[string]updateSource    `json:"sources,omitempty"`
	Snoozes map[string]snooze          `json:"snoozes"`
	Seen    map[string]map[string]seen `json:"seen,omitempty"` // user ID -> server -> what it has offered
}

// seen is what a management server has offered to a user before, so it can't go back
// and offer an older version, and the user sees if it stops telling anything new.
// It counts only as long as the key that signed it: whoever has stolen a release key
// can name any version and date, and withdrawing the key must undo that.
type seen struct {
	Key     string    `json:"key,omitempty"`     // ID of the release key
	Version string    `json:"version,omitempty"` // the highest one chosen
	Date    time.Time `json:"date"`              // of the newest signed text
	Used    time.Time `json:"used"`
}

// updateSource is a management server that has served a signed update. There's
// one per user: anyone can copy the current signed feed to a server of their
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
	maxSeen       = 8  // servers remembered in seen, per user

	// oldInfoAfter is when the settings page asks whether the server is up to date.
	oldInfoAfter = 60 * 24 * time.Hour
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
	var st ipc.UpdateState
	var from, key string
	silent := map[string]bool{}
	better := map[string]int{"available": 3, "system_too_old": 2, "up_to_date": 1}
	for _, source := range u.sourcesToAsk() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		got, err := u.fetch(ctx, source, u.usersOf(source)...)
		cancel()
		if err != nil {
			silent[source] = true
			log.Printf("update: periodic check: %v", err)
			continue
		}
		has := got.state()
		if better[has.State] > better[st.State] || has.State == st.State && update.Newer(has.LatestVersion, st.LatestVersion) {
			st, from, key = has, source, got.key
		}
	}
	if st.State == "" {
		return
	}

	u.mu.Lock()
	// Leave an install's progress alone, and also an update whose own server didn't
	// answer this time, unless there's a newer one.
	if u.busy || (u.offered != nil && silent[u.offered.url] && u.keepOffer(st, from)) {
		u.mu.Unlock()
		return
	}
	st = u.found(st, from, key)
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

// usersOf lists the users whose app gets updates from this server.
func (u *Updater) usersOf(serverURL string) []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	var users []string
	for user, s := range u.sources {
		if s.URL == serverURL {
			users = append(users, user)
		}
	}
	return users
}

// wentBack reports whether the chosen version is lower than what this server had for
// each of these users before, and remembers it otherwise, unless this system may be
// too old for it: then the one that fits would seem to go back, for ever. It counts per
// user and server, so nobody can hold up updates for others with a server of their own.
func (u *Updater) wentBack(serverURL string, users []string, got *published) bool {
	u.mu.Lock()
	back := len(users) > 0 && got.chosen != nil
	changed := false
	for _, user := range users {
		before := u.seen[user][serverURL]
		if before.Key != got.key {
			before = seen{}
		}
		now := seen{Key: got.key, Version: before.Version, Date: before.Date, Used: u.now()}
		if got.chosen != nil && !update.Newer(before.Version, got.chosen.Version) {
			back = false
			if !got.unsure {
				now.Version = got.chosen.Version
			}
		}
		if got.date.After(now.Date) {
			now.Date = got.date
		}
		if now.Version == before.Version && now.Date.Equal(before.Date) && now.Used.Sub(before.Used) < 24*time.Hour {
			continue
		}
		changed = true
		if u.seen[user] == nil {
			u.seen[user] = map[string]seen{}
		}
		u.seen[user][serverURL] = now
		dropOldest(u.seen[user], maxSeen, func(s seen) time.Time { return s.Used })
		dropOldest(u.seen, maxSources, func(servers map[string]seen) (last time.Time) {
			for _, s := range servers {
				if s.Used.After(last) {
					last = s.Used
				}
			}
			return last
		})
	}
	u.mu.Unlock()
	if changed {
		u.savePrefs()
	}
	return back
}

// dropOldest removes the entries used longest ago until there are at most limit.
func dropOldest[T any](m map[string]T, limit int, used func(T) time.Time) {
	for len(m) > limit {
		oldest, found := "", false // "" is a key too, sharedSource
		for k, v := range m {
			if !found || used(v).Before(used(m[oldest])) {
				oldest, found = k, true
			}
		}
		delete(m, oldest)
	}
}

// oldInfo returns the date of the last signed information from a user's server if
// that's long ago, and "" otherwise. This program's own date counts as the first, so
// a server that never sends anything signed is noticed too. The caller holds u.mu.
func (u *Updater) oldInfo(p ipc.Principal, serverURL string) string {
	last, _ := time.Parse(time.RFC3339, update.BuildDate)
	if s := u.seen[p.UserID][serverURL]; s.Key == u.release && s.Date.After(last) {
		last = s.Date
	}
	if last.IsZero() || u.now().Sub(last) <= oldInfoAfter {
		return ""
	}
	return last.UTC().Format(time.RFC3339)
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
	dropOldest(u.sources, maxSources, func(s updateSource) time.Time { return s.Used })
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
	for user, servers := range p.Seen {
		if servers != nil {
			u.seen[user] = servers
		}
	}
}

func (u *Updater) savePrefs() {
	u.saveMu.Lock()
	defer u.saveMu.Unlock()
	u.mu.Lock()
	p := updatePrefs{Sources: map[string]updateSource{}, Snoozes: map[string]snooze{}, Seen: map[string]map[string]seen{}}
	for k, v := range u.sources {
		p.Sources[k] = v
	}
	for k, v := range u.snoozes {
		if time.Now().Before(v.Until) {
			p.Snoozes[k] = v
		}
	}
	for k, v := range u.seen {
		p.Seen[k] = maps.Clone(v)
	}
	u.mu.Unlock()
	data, _ := json.MarshalIndent(p, "", "  ")
	if err := u.writeFile(prefsFile, data); err != nil {
		log.Printf("update: save preferences: %v", err)
	}
}
