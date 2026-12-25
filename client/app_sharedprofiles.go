package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"wg-client/internal/config"
	wgcrypto "wg-client/internal/crypto"
	"wg-client/internal/ipc"
	"wg-client/internal/managed"
)

// WireGuard profiles a person imported and has on all of their devices
// ("uconf:<server id>" in the frontend). The server's docs/user-profiles-api.md
// has the format and the rules, which are the same in all apps.
//
// The server keeps them encrypted. The app has only their names; the content is
// fetched for connecting, kept in memory and never written to disk or logged.

const uconfPrefix = "uconf:"

// emitEvent sends an event to the frontend. A variable so tests can see them.
var emitEvent = runtime.EventsEmit

// oldAndroidFormat reports whether an Android app up to 0.7.33 stored a profile:
// a JSON object with exactly the text "ct". Only the phone that wrote it can open it.
func oldAndroidFormat(data []byte) bool {
	var m map[string]any
	if json.Unmarshal(data, &m) != nil || len(m) != 1 {
		return false
	}
	_, ok := m["ct"].(string)
	return ok
}

// openProfile opens a profile as the server has it.
func openProfile(key, data []byte) ([]byte, error) {
	if oldAndroidFormat(data) {
		return nil, errors.New(tr("err.profileOldAndroid"))
	}
	plain, err := wgcrypto.DecryptAES256GCM(key, data)
	if err != nil {
		return nil, errors.New(tr("err.profileUnreadable"))
	}
	return plain, nil
}

// checkProfile refuses a text that isn't a complete WireGuard configuration, before
// it is stored here or on the server. The window knows the error by its start.
func checkProfile(content string) (*config.TunnelConfig, error) {
	cfg, err := config.Check(content)
	if err != nil {
		return nil, errors.New("parse config: " + tr("err.profileIncomplete") + problemPlace(err))
	}
	return cfg, nil
}

// problemPlace is where in the text the problem is, in brackets, "" if unknown.
func problemPlace(err error) string {
	var p *config.Problem
	if !errors.As(err, &p) {
		return ""
	}
	place := p.Place
	if p.Line > 0 {
		place = strings.ReplaceAll(tr("err.profileLine"), "{n}", strconv.Itoa(p.Line))
	}
	return " (" + place + ")"
}

// listChangedLocked makes every answer to a question asked until now an old one: this
// app has just changed the list itself. Called with mMu held.
func (a *App) listChangedLocked() {
	a.mListAsked++
	a.mListTaken = a.mListAsked
}

// deletedProfiles returns which of the known profiles the server no longer lists.
func deletedProfiles(known map[string]string, listed []managed.UserConfigInfo) []string {
	there := make(map[string]bool, len(listed))
	for _, p := range listed {
		there[uconfPrefix+p.ID] = true
	}
	var gone []string
	for key := range known {
		if !there[key] {
			gone = append(gone, key)
		}
	}
	return gone
}

// connectedProfiles returns the profiles in names that have a tunnel.
func connectedProfiles(names, tunnels map[string]string) map[string]string {
	up := make(map[string]string, len(tunnels))
	for key := range tunnels {
		up[key] = names[key]
	}
	return up
}

func isNotFound(err error) bool {
	var apiErr *managed.APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound
}

// sharedProfileErr is why a call of mc for a shared profile failed, for the person
// to read.
func (a *App) sharedProfileErr(mc *managed.Client, err error) error {
	if handled := a.handleManagedAuthError(mc, err); handled != nil {
		return handled
	}
	var apiErr *managed.APIError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict {
		a.refreshManagedInfo() // imports may just have been turned off
	}
	return a.serverErr(err)
}

// ImportSharedTunnel imports a WireGuard config for all of the person's devices.
// When the server can't take it, it is stored nowhere else: the person decides again.
// try is the import page this is for, see KeepOnlyHere.
func (a *App) ImportSharedTunnel(try, name, configContent string) (*ipc.TunnelInfo, error) {
	if err := a.ensureConnected(); err != nil {
		return nil, err
	}
	cfg, err := checkProfile(configContent)
	if err != nil {
		return nil, err
	}
	done, err := a.claimProfile("new " + try)
	if err != nil {
		return nil, err
	}
	defer done()
	if name = strings.TrimSpace(name); name == "" {
		// As the service names them; the server needs a name. The same for every try of
		// this page, or trying again wouldn't find the copy that is there.
		name = "tunnel-" + uuid.NewSHA1(uuid.Nil, []byte(try)).String()[:8]
	}
	return a.storeProfile(try, name, cfg, "err.profileNotStored", nil)
}

// storeProfile puts a profile on the server for all devices, and on the list once it
// is known to open there. A copy that couldn't be checked isn't deleted, as another
// device may rely on it already; the error says that it may be there. notStored is the
// text for one that doesn't open. ready, if any, has the last word.
func (a *App) storeProfile(try, name string, cfg *config.TunnelConfig, notStored string, ready func() error) (*ipc.TunnelInfo, error) {
	a.mMu.Lock()
	mc := a.mClient
	a.mMu.Unlock()
	if mc == nil {
		return nil, errNotSignedIn
	}
	name = storedName(name)
	id, noneLeft, err := a.putProfile(mc, try, name, cfg, notStored)
	if err == nil && !a.signedIn(mc) {
		err = errNotSignedIn
	}
	if err == nil && ready != nil {
		err = ready()
	}
	if err == nil {
		log.Printf("profile %q is on the server (id=%s)", name, id)
		return a.addSharedProfile(mc, try, id, name), nil
	}

	err = a.sharedProfileErr(mc, err)
	a.mMu.Lock()
	sent := len(a.mSent[try]) > 0 // no longer known once the person signed out
	a.mMu.Unlock()
	if noneLeft || !sent {
		return nil, err
	}
	reason := err.Error()
	if !a.signedIn(mc) {
		reason = tr("err.sessionExpired") // the window shows nothing for err itself
	}
	return nil, errors.New(reason + " " + tr("err.profileCopyMayStay"))
}

// storedName is a profile's name as the server takes and lists it: without spaces around
// it, and at most 128 bytes. A longer one loses whole characters at its end.
func storedName(name string) string {
	name = strings.TrimSpace(name)
	for len(name) > 128 {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	return strings.TrimSpace(name)
}

// putProfile returns the ID of a profile on the server that has this name and text and
// opens there. One that is there already is used: it is from an earlier try, or of
// another device. When it fails, noneLeft says that nothing this try sent is there.
func (a *App) putProfile(mc *managed.Client, try, name string, cfg *config.TunnelConfig, notStored string) (id string, noneLeft bool, err error) {
	// Written anew: the Android app refuses a file with anything it doesn't know,
	// such as PostUp, which no app runs.
	content := cfg.Format()
	id, noneLeft, err = a.findProfile(mc, try, name, content)
	if err != nil || id != "" {
		return id, noneLeft, err
	}
	key, err := a.fetchConfigKey(mc) // the one kept here can be out of date
	if err != nil {
		return "", noneLeft, err
	}
	encrypted, err := wgcrypto.EncryptAES256GCM(key, []byte(content))
	if err != nil {
		return "", noneLeft, fmt.Errorf("encrypt config: %w", err)
	}
	a.mMu.Lock()
	if a.mClient != mc { // signed out: nothing is stored any more
		a.mMu.Unlock()
		return "", noneLeft, errNotSignedIn
	}
	sent := &sentProfile{name: name, privateKey: cfg.Interface.PrivateKey, text: content, encrypted: encrypted}
	a.mSent[try] = append(a.mSent[try], sent)
	a.mMu.Unlock()

	sentID, sendErr := mc.UploadUserConfig(name, encrypted)
	refused := sendErr != nil && !unanswered(sendErr)
	if refused {
		a.forgetSent(try, sent)
		return "", noneLeft, sendErr
	}
	a.mMu.Lock()
	sent.id = sentID
	a.mMu.Unlock()
	// No answer doesn't mean that nothing was stored. And an answer doesn't mean that it
	// opens: servers up to 0.7.37 can have replaced the key meanwhile.
	id, noneLeft, err = a.findProfile(mc, try, name, content)
	switch {
	case err != nil || id != "":
		return id, noneLeft, err
	case sendErr != nil:
		return "", noneLeft, sendErr
	}
	log.Printf("profile %q doesn't open as it was sent", name)
	return "", noneLeft, errors.New(tr(notStored))
}

// findProfile returns the ID of a profile on the server with this name and text, ""
// when there is none. It opens with the key that the other devices get now. A copy
// that this try has sent and that doesn't open as it was sent is deleted, because
// nobody can use it. One with an earlier text of the import page stays: another device
// may rely on it. noneLeft says that there is no copy of this try.
func (a *App) findProfile(mc *managed.Client, try, name, content string) (id string, noneLeft bool, err error) {
	listed, err := mc.ListUserConfigs()
	if err != nil {
		return "", false, err
	}
	a.mMu.Lock()
	sent := a.mSent[try]
	a.mMu.Unlock()
	noneLeft = true
	var key []byte
	for _, p := range listed {
		if p.Name != name {
			// The person has changed the name since. Without an answer only that is known.
			if slices.ContainsFunc(sent, func(s *sentProfile) bool { return s.id == p.ID || s.id == "" && s.name == p.Name }) {
				noneLeft = false
			}
			continue
		}
		if key == nil {
			if key, err = a.fetchConfigKey(mc); err != nil {
				return "", false, err
			}
		}
		data, err := mc.DownloadUserConfig(p.ID)
		if err != nil {
			return "", false, err
		}
		plain, err := openProfile(key, data)
		i := slices.IndexFunc(sent, func(s *sentProfile) bool { return s.id == p.ID || bytes.Equal(s.encrypted, data) })
		if i < 0 { // another device's
			if err == nil && sameProfile(plain, content) {
				return p.ID, false, nil
			}
			continue
		}
		if err == nil && string(plain) == sent[i].text {
			if sent[i].text == content {
				return p.ID, false, nil
			}
			noneLeft = false
			continue
		}
		if err := mc.DeleteUserConfig(p.ID); err != nil && !isNotFound(err) {
			return "", false, err
		}
		sent = a.forgetSent(try, sent[i])
	}
	return "", noneLeft, nil
}

// forgetSent is for a copy that isn't on the server. It returns the others of the page.
func (a *App) forgetSent(try string, gone *sentProfile) []*sentProfile {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	left := slices.DeleteFunc(a.mSent[try], func(s *sentProfile) bool { return s == gone })
	if a.mSent[try] = left; len(left) == 0 {
		delete(a.mSent, try)
	}
	return left
}

// sameProfile reports whether an opened profile is what this app would write as content.
// Each app has its own order of the lines, so it is read and written again.
func sameProfile(plain []byte, content string) bool {
	cfg, err := config.Check(string(plain))
	return err == nil && cfg.Format() == content
}

// sentProfile is a profile as it was sent to the server. The nonce is random, so no
// other device can have stored the same bytes.
type sentProfile struct {
	id         string // on the server, "" when it didn't answer
	name       string // as the server lists it
	privateKey string // the profile it is of, also when its text was corrected
	text       string
	encrypted  []byte
}

// onlyHere, before a profile's ID, claims it while its copies are deleted from the server.
// Shared again now, it could use one of them and be deleted here: then it is nowhere.
const onlyHere = "only here "

// KeepOnlyHere is called when the person wants a profile only on this device, and it
// is stored here as id. The copies of it that the same page (try) sent to the server
// before go. One of another file that was tried on the page stays: that file isn't
// here, so it can be the only one. The error says that a copy is still there, or may be.
func (a *App) KeepOnlyHere(try, id string) error {
	a.mMu.Lock()
	sent, mc := a.mSent[try], a.mClient
	delete(a.mSent, try)
	a.mMu.Unlock()
	if len(sent) == 0 {
		return nil
	}
	mayStay := errors.New(tr("err.profileCopyMayStay"))
	if mc == nil {
		return mayStay
	}
	done, err := a.claimProfile(onlyHere + id)
	if err != nil {
		return mayStay
	}
	defer done()
	defer a.ManagedCheckServerNow() // the list shows what stays
	privateKey, err := a.privateKeyHere(id)
	if err != nil {
		log.Printf("keep profile %s only here: %v", id, err)
		return mayStay
	}
	var stays error
	for _, s := range sent {
		if s.privateKey != privateKey {
			stays = mayStay
			continue
		}
		id, err := idOf(mc, s)
		if err != nil {
			_ = a.handleManagedAuthError(mc, err)
			return mayStay
		}
		if id != "" && a.deleteSharedProfile(uconfPrefix+id) != nil {
			return errors.New(tr("err.profileCopyLeft"))
		}
	}
	return stays
}

// privateKeyHere returns the private key of a profile that is stored on this device.
func (a *App) privateKeyHere(id string) (string, error) {
	if err := a.ensureConnected(); err != nil {
		return "", err
	}
	profile, err := a.client.ExportTunnel(id)
	if err != nil {
		return "", err
	}
	cfg, err := config.ParseString(profile.ConfigContent)
	if err != nil {
		return "", err
	}
	return cfg.Interface.PrivateKey, nil
}

// idOf returns the ID a sent profile has on the server, "" when it isn't there.
func idOf(mc *managed.Client, s *sentProfile) (string, error) {
	if s.id != "" {
		return s.id, nil
	}
	listed, err := mc.ListUserConfigs() // it didn't answer
	if err != nil {
		return "", err
	}
	for _, p := range listed {
		if p.Name != s.name {
			continue
		}
		if data, err := mc.DownloadUserConfig(p.ID); err != nil || bytes.Equal(data, s.encrypted) {
			return p.ID, err
		}
	}
	return "", nil
}

// errNotSignedIn is not for the person to read: the window tells it in its own way.
var errNotSignedIn = errors.New("not logged in")

// signedIn reports whether mc is still the sign-in.
func (a *App) signedIn(mc *managed.Client) bool {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	return a.mClient == mc
}

// unanswered reports whether the server may have done what it was asked for although
// the call failed: it was asked, and it didn't refuse.
func unanswered(err error) bool {
	var refused *managed.APIError
	var setup *managed.SetupRequiredError
	if errors.As(err, &refused) || errors.As(err, &setup) || errors.Is(err, managed.ErrAuthInvalid) || errors.Is(err, managed.ErrDeviceRevoked) {
		return false
	}
	var network *net.OpError
	return !errors.As(err, &network) || network.Op != "dial"
}

// addSharedProfile puts a profile that was just stored on the list.
func (a *App) addSharedProfile(mc *managed.Client, try, id, name string) *ipc.TunnelInfo {
	key := uconfPrefix + id
	a.mMu.Lock()
	if a.mClient == mc { // still signed in
		delete(a.mSent, try)
		a.mUserConfigs[key] = name
		a.listChangedLocked()
	}
	a.mMu.Unlock()
	return sanitizeTunnelInfo(&ipc.TunnelInfo{ID: key, Name: name, Status: ipc.StatusDisconnected})
}

// ShareTunnel puts a profile that is only on this device on all of the person's
// devices. The copy here is deleted only once the shared one is known to open. try is
// the page this is for, see KeepOnlyHere.
func (a *App) ShareTunnel(try, id string) (*ipc.TunnelInfo, error) {
	if err := a.ensureConnected(); err != nil {
		return nil, err
	}
	done, err := a.claimProfile(id)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := a.checkNotShared(onlyHere + id); err != nil {
		return nil, err
	}
	if err := a.checkNotInUse(id); err != nil {
		return nil, err
	}
	profile, err := a.client.ExportTunnel(id)
	if err != nil {
		log.Printf("share profile %s: %v", id, err)
		return nil, errors.New(tr("err.profileNotShared"))
	}
	// An older version of the app may have stored it without the check.
	cfg, err := config.Check(profile.ConfigContent)
	if err != nil {
		return nil, errors.New(tr("err.profileNotShareable") + problemPlace(err))
	}
	shared, err := a.storeProfile(try, profile.Name, cfg, "err.profileNotShared", func() error {
		return a.checkNotInUse(id) // it may have been connected meanwhile
	})
	if err != nil {
		return nil, err
	}
	if err := a.client.DeleteTunnel(id); err != nil {
		// The shared one is good, so it stays and both are on the list.
		log.Printf("share profile %s: delete it here: %v", id, err)
		if a.ctx != nil {
			emitEvent(a.ctx, "wgprofile.lost", map[string]string{"name": profile.Name, "reason": tr("err.profileNotDeleted")})
		}
	}
	return shared, nil
}

// claimProfile claims a profile of this device while it is shared or deleted, until
// the returned function is called. Otherwise it could be shared twice, or be on all
// devices after the person deleted it.
func (a *App) claimProfile(id string) (func(), error) {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	if a.mStoring[id] {
		return nil, errors.New(tr("err.profileSharing"))
	}
	a.mStoring[id] = true
	return func() {
		a.mMu.Lock()
		delete(a.mStoring, id)
		a.mMu.Unlock()
	}, nil
}

// checkNotShared refuses to connect a profile that is being shared: it is deleted
// here in a moment.
func (a *App) checkNotShared(id string) error {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	if a.mStoring[id] {
		return errors.New(tr("err.profileSharing"))
	}
	return nil
}

// checkNotInUse refuses a profile of this device that is up or coming up.
func (a *App) checkNotInUse(id string) error {
	tunnels, err := a.client.ListTunnels()
	if err != nil {
		return err
	}
	for _, t := range tunnels {
		if t.ID == id && (t.Status == ipc.StatusConnected || t.Status == ipc.StatusConnecting) {
			return errors.New(tr("err.profileInUse"))
		}
	}
	return nil
}

// deleteSharedProfile deletes a profile from the server, so for all devices.
func (a *App) deleteSharedProfile(key string) error {
	a.mMu.Lock()
	mc := a.mClient
	name, listed := a.mUserConfigs[key]
	if mc != nil {
		// Off the list first, or the sync could take it for deleted elsewhere.
		delete(a.mUserConfigs, key)
		a.listChangedLocked()
	}
	a.mMu.Unlock()
	if mc == nil {
		return fmt.Errorf("not logged in")
	}
	err := mc.DeleteUserConfig(strings.TrimPrefix(key, uconfPrefix))
	failed := err != nil && !isNotFound(err)
	a.mMu.Lock()
	a.listChangedLocked()
	if failed && listed && a.mClient == mc {
		a.mUserConfigs[key] = name
	} else {
		delete(a.mUserConfigs, key)
	}
	tunnelID := a.mUserConfigTunnels[key]
	a.mMu.Unlock()
	if failed {
		return a.sharedProfileErr(mc, err)
	}
	if tunnelID != "" {
		a.endUserConfigTunnel(key, tunnelID)
	}
	return nil
}

// profileGone ends the connection of a profile that is no longer on the server's
// list, with a message.
func (a *App) profileGone(key, name string) {
	a.mMu.Lock()
	tunnelID := a.mUserConfigTunnels[key]
	a.mMu.Unlock()
	log.Printf("profile %q (%s) is no longer on the server", name, key)
	if tunnelID != "" && a.endUserConfigTunnel(key, tunnelID) && a.ctx != nil {
		lost := map[string]string{"name": name, "reason": tr("err.profileDeletedInUse")}
		if a.isListed(name) {
			lost = map[string]string{"reason": changedText(name)}
		}
		emitEvent(a.ctx, "wgprofile.lost", lost)
	}
}

// whyNotGiven says why the server didn't give a profile that was on the list. It
// answers the same when the profile was deleted and, up to 0.7.37, when reading it
// failed, so the list is read again.
func (a *App) whyNotGiven(mc *managed.Client, key, name string, answer error) error {
	if err := a.syncServerConfigs(mc); err != nil {
		return a.sharedProfileErr(mc, err)
	}
	if !a.signedIn(mc) {
		return errNotSignedIn
	}
	a.mMu.Lock()
	_, there := a.mUserConfigs[key]
	a.mMu.Unlock()
	if there {
		return a.sharedProfileErr(mc, answer)
	}
	if a.ctx != nil {
		emitEvent(a.ctx, "servers.changed") // the window shows the new list
	}
	return a.goneErr(name)
}

// goneErr is for a profile that the list no longer has. An older Android app may have
// stored it again under another ID; then it wasn't deleted.
func (a *App) goneErr(name string) error {
	if a.isListed(name) {
		return errors.New(changedText(name))
	}
	return errors.New(tr("err.profileDeleted"))
}

// isListed reports whether a shared profile has this name.
func (a *App) isListed(name string) bool {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	return slices.Contains(slices.Collect(maps.Values(a.mUserConfigs)), name)
}

func changedText(name string) string {
	return strings.ReplaceAll(tr("err.profileChanged"), "{name}", name)
}

// forgetSharedProfilesLocked empties the list, because the person signed out. It
// returns the tunnels that were up, to be removed once mMu is free again.
func (a *App) forgetSharedProfilesLocked() (tunnelIDs []string) {
	for _, tunnelID := range a.mUserConfigTunnels {
		tunnelIDs = append(tunnelIDs, tunnelID)
	}
	a.mUserConfigs = make(map[string]string)
	a.mUserConfigTunnels = make(map[string]string)
	a.mSent = make(map[string][]*sentProfile)
	a.mConfigKey = nil
	return tunnelIDs
}
