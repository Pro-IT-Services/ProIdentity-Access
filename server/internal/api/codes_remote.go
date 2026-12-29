//go:build remote

package api

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"proidentity/internal/auth"
	"proidentity/internal/notify"
	"proidentity/internal/remotehook"
	"proidentity/internal/storagekey"
)

// The 6-digit code from the phone also confirms connections in remote management, for people without a security key. The secrets, the used codes and
// ProIdentity stay on this side. How many wrong ones somebody has, whether this second factor counts there, and what a code opens, remote management
// decides itself.

const purposeRemote = "remote"

// A code that has signed somebody in opens nothing there, and the other way round.
func init() { totpPurposes[purposeRemote] = struct{ everyday bool }{} }

// startStep is the time step in which this server has started. The used codes from before were only in the memory of the last one, which has also taken
// those of the step after its own. So codes begin to count two steps later.
var startStep = time.Now().Unix() / 30

// RemoteCodes is for remotehook.Hook.Start.
func (s *Server) RemoteCodes() remotehook.Codes { return &remoteCodes{s: s} }

type remoteCodes struct {
	s      *Server
	mu     sync.Mutex
	linked []time.Time // checks at ProIdentity in the last minute
}

// Of the 10 checks in a minute that ProIdentity allows this server, for all people together, at least these stay for signing in.
const mostLinked = 5

func (r *remoteCodes) owner(person string) (u codeOwner, which string, err error) {
	var row struct {
		codeOwner
		Enabled bool `db:"totp_enabled"`
	}
	err = r.s.db.Get(&row, "SELECT id, email, totp_method, totp_secret, totp_enabled FROM users WHERE id=? AND is_active=1", person)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !row.Enabled {
		return u, "", nil
	}
	if err != nil {
		return u, "", err
	}
	var name string
	if row.Method == totpMethodProIdentity {
		// With another API key somebody else may answer for the same email address. So it counts like another phone.
		key, err := r.s.secretSetting(storagekey.PushAPIKey)
		if err == nil && key == "" {
			err = errNotSetUp
		}
		if err != nil {
			return u, "", err
		}
		name = "proidentity " + strings.ToLower(row.Email) + " " + key
	} else {
		if row.Secret == nil || *row.Secret == "" {
			return u, "", nil
		}
		secret, err := r.s.key.Open(storagekey.TOTPSecret, row.ID, *row.Secret)
		if err != nil {
			return u, "", err
		}
		name = "app " + string(secret)
	}
	return row.codeOwner, fmt.Sprintf("%x", sha256.Sum256([]byte("proidentity-access second factor of "+row.ID+" "+name))), nil
}

func (r *remoteCodes) Which(person string) (string, error) {
	_, which, err := r.owner(person)
	return which, err
}

func (r *remoteCodes) Check(person, which, code string) (remotehook.Verdict, error) {
	u, now, err := r.owner(person)
	code = strings.TrimSpace(code)
	switch {
	case err != nil:
		return remotehook.CodeWrong, err
	case now == "" || now != which:
		return remotehook.CodeOther, nil
	case u.Method == totpMethodProIdentity:
		return r.checkLinked(u, code)
	}
	secret, err := r.s.key.Open(storagekey.TOTPSecret, u.ID, *u.Secret)
	if err != nil {
		return remotehook.CodeWrong, err
	}
	step, ok := auth.MatchTOTPStep(string(secret), code, time.Now())
	switch {
	case !ok:
		return remotehook.CodeWrong, nil
	case step < startStep+2 || !takeTOTPStep(u.ID, purposeRemote, step):
		return remotehook.CodeUsed, nil
	}
	return remotehook.CodeRight, nil
}

func (r *remoteCodes) checkLinked(u codeOwner, code string) (remotehook.Verdict, error) {
	if x, ok := linkedUsed.Load(u.ID); ok && x.(usedLinked).code == code && time.Since(x.(usedLinked).at) < 2*time.Minute {
		return remotehook.CodeUsed, nil
	}
	r.mu.Lock()
	for len(r.linked) > 0 && time.Since(r.linked[0]) > time.Minute {
		r.linked = r.linked[1:]
	}
	busy := len(r.linked) >= mostLinked
	if !busy {
		r.linked = append(r.linked, time.Now())
	}
	r.mu.Unlock()
	if busy {
		return remotehook.CodeBusy, nil
	}
	right, err := r.s.checkCode(u, purposeRemote, code)
	if err != nil || !right {
		return remotehook.CodeWrong, err
	}
	return remotehook.CodeRight, nil
}

// Reset does what a full admin does in the panel for somebody who has lost the phone.
func (r *remoteCodes) Reset(person string) error {
	tx, err := r.s.db.Beginx()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE users SET totp_enabled=0, totp_secret=NULL, totp_pending_secret=NULL, totp_method='local', setup_complete=0, token_version=token_version+1 WHERE id=?", person); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM passkeys WHERE user_id=?", person); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_ = r.s.sessions.TerminateUserSessions(person)
	r.s.notify.Emit(notify.Event{Kind: notify.TwoFactorOff, UserID: person, Note: "Root has reset it on the server."})
	return nil
}
