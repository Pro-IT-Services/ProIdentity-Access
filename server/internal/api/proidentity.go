package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"proidentity/internal/api/admin"
	"proidentity/internal/notify"
	"proidentity/internal/pushauth"
)

// How this server talks to ProIdentity: with the second encryption, and signed, as soon as ProIdentity takes that. The
// rules stand in pushauth.Protection. Here is who finds it out, and what the panel says.

// proIdentity is ProIdentity itself, or the stand-in of a test.
func (s *Server) proIdentity() *pushauth.Cloud {
	if s.cloud != nil {
		return s.cloud
	}
	return pushauth.Here()
}

// pushAccount is empty if there is no API key that can be used.
func (s *Server) pushAccount() pushauth.Account {
	a, err := pushauth.Read(s.db, s.key)
	if err != nil {
		log.Printf("ProIdentity API key: %v", err)
		return pushauth.Account{}
	}
	return a
}

// pushAuthClient is nil if there is no key. Approvals, codes and alerts use the same one. Alerts work whether or not
// push approval is on.
func (s *Server) pushAuthClient() *pushauth.Client {
	a := s.pushAccount()
	if a.APIKey == "" {
		return nil
	}
	return s.proIdentity().Client(a)
}

// checkPause is between two checks that nobody has asked for by hand.
var checkPause = 10 * time.Second

// watchProIdentity finds out by itself how ProIdentity takes requests: after an update, after another API key, and when
// ProIdentity refuses the way of a request. While a key can't use the second encryption, it looks once an hour whether
// somebody has allowed it.
func (s *Server) watchProIdentity(ctx context.Context) {
	asked := false
	for {
		wait := time.Hour
		a, err := pushauth.Read(s.db, s.key)
		if asked || errors.Is(err, pushauth.ErrProtection) || a.APIKey != "" && !a.Sealed && (s.pushAuthEnabled() || s.setting("notifications_enabled") == "true") {
			if _, found, err := s.checkProIdentity(ctx, ""); err != nil {
				log.Printf("ProIdentity: %v", err)
			} else if errors.Is(found.Push, pushauth.ErrNoAnswer) {
				wait = time.Minute
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkPause):
		}
		select {
		case <-ctx.Done():
			return
		case <-s.proIdentity().Changed:
			asked = true
		case <-time.After(wait):
			asked = false
		}
	}
}

// checkProIdentity asks ProIdentity, with calls that reach nobody, and keeps what counts from now on. id is what an
// admin has entered as the ID of the waiting key pair, or "".
func (s *Server) checkProIdentity(ctx context.Context, id string) (now pushauth.Account, found pushauth.Found, err error) {
	s.checking.Lock()
	defer s.checking.Unlock()
	was, err := pushauth.Read(s.db, s.key)
	damaged := errors.Is(err, pushauth.ErrProtection)
	if err != nil && !damaged || was.APIKey == "" {
		return was, found, err
	}
	now, found = s.proIdentity().Check(ctx, was, id)
	if now == was && !damaged {
		return now, found, nil
	}
	// The protection belongs to one API key. If there is another one by now, this one counts for nothing.
	if a, _ := pushauth.Read(s.db, s.key); a.APIKey != was.APIKey {
		return was, found, errors.New("another API key was entered meanwhile. Try again")
	}
	if now.Sealed != was.Sealed || now.Signer != was.Signer {
		log.Printf("ProIdentity: second encryption %t, signed requests %t", now.Sealed, now.Signer.ID != "")
	}
	return now, found, now.Save(s.db, s.key)
}

type capability struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

func capabilityOf(err error) capability {
	if err != nil {
		return capability{Message: pushauth.Explain(err)}
	}
	return capability{true, "The key is accepted."}
}

// protectionLine is one line in the panel: state is "on", "off" or "problem".
type protectionLine struct {
	State   string `json:"state"`
	Message string `json:"message"`
}

type proIdentityState struct {
	Push          capability `json:"push"`
	Notifications capability `json:"notifications"`
	// Key: there is an API key. Without one the rest is empty.
	Key        bool           `json:"key"`
	Encryption protectionLine `json:"encryption"`
	Signed     protectionLine `json:"signed"`
	Address    protectionLine `json:"address"`
	// SigningKey is the public half of a pair that ProIdentity hasn't taken yet.
	SigningKey string `json:"signing_key,omitempty"`
	// Said is what came of the ID that was sent along.
	Said capability `json:"said"`
}

const extraAndV2 = `"Extra, and nothing else" and "Accept only API v2"`

func describeProIdentity(a pushauth.Account, f pushauth.Found, id string) (out proIdentityState) {
	out.Push, out.Notifications = capabilityOf(f.Push), capabilityOf(f.Notifications)
	if a.APIKey == "" {
		none := capability{Message: "No API key is saved."}
		out.Push, out.Notifications = none, none
		return out
	}
	out.Key, out.SigningKey = true, a.Next.Public()

	no, refused := pushauth.AsAPIError(f.Push)
	old, notTaken := pushauth.AsAPIError(f.Encrypted)
	// It came through encrypted, and what ProIdentity refuses is something else.
	through := refused && no.Sealed && (no.Status == http.StatusUnauthorized || slices.Contains([]string{"forbidden", "address_not_allowed", "capability_missing"}, no.Code))
	switch {
	case a.Sealed && (f.Works() || through):
		out.Encryption = protectionLine{"on", "In ProIdentity's panel you can also switch on " + extraAndV2 + " for this key: this server sends nothing else any more. Not if another program still uses the key without encryption."}
	case a.Sealed && refused:
		out.Encryption = protectionLine{"problem", pushauth.Explain(f.Push) + " This server uses the key only with the second encryption, so it has to stay on \"Extra\" there."}
	case !f.Works():
		out.Encryption = protectionLine{"problem", pushauth.Explain(f.Push)}
	case notTaken && old.Code != "sealed_clock":
		out.Encryption = protectionLine{"off", "Everything works as before, with HTTPS alone. In ProIdentity's panel, open this key, Protection, and choose \"Extra\". Then click Test."}
	case errors.Is(f.Encrypted, pushauth.ErrNoAnswer) && !errors.Is(f.Encrypted, pushauth.ErrUnsealed) && !errors.Is(f.Encrypted, pushauth.ErrClock):
		out.Encryption = protectionLine{"off", "Everything works as before, with HTTPS alone. Something holds up the encrypted requests, for example a web filter. Make an exception there for verify.proidentity.cloud."}
	default:
		out.Encryption = protectionLine{"off", "Everything works as before, with HTTPS alone. " + pushauth.Explain(f.Encrypted)}
	}

	switch {
	case f.Demanded && refused && strings.HasPrefix(no.Code, "client_proof"):
		out.Signed = protectionLine{"problem", pushauth.Explain(f.Push)}
	case a.Signer.ID != "":
		out.Signed = protectionLine{"on", "A stolen API key alone is useless. ID of this server's key: " + a.Signer.ID}
	case a.Sealed:
		out.Signed = protectionLine{"off", "With them, a stolen API key alone is useless."}
	default:
		out.Signed = protectionLine{"off", "First the second encryption. With signed requests, a stolen API key alone is useless."}
	}

	out.Address = protectionLine{"off", "In ProIdentity's panel, under \"Allowed addresses\", enter the public address with which this server goes out to the internet. ProIdentity doesn't say here whether that is on, or which address it sees."}
	if refused && no.Code == "address_not_allowed" {
		out.Address = protectionLine{"problem", pushauth.Explain(no)}
	}

	switch {
	case id == "":
	case a.Signer.ID == id && f.Works():
		out.Said = capability{true, "Done. ProIdentity takes only requests that this server has signed. Now you can switch on there: " + extraAndV2 + "."}
	case f.Works():
		out.Said = capability{Message: "ProIdentity doesn't ask for signatures yet. Save the value from step 1 there first, for this API key."}
	case f.Demanded && a.Signer.ID != id && refused && no.Code != "address_not_allowed" && no.Status != http.StatusTooManyRequests && no.Status < 500:
		out.Said = capability{Message: "ProIdentity doesn't take this server's signature. Is this the ID beside your key there, and did you paste the value from step 1? Until this is right, approvals, codes and alerts wait. If you remove the key there, everything works again as before."}
	default:
		out.Said = capability{Message: pushauth.Explain(f.Push)}
	}
	return out
}

// GET /api/v1/admin/settings/proidentity looks how the saved key is used. POST …/test does the same, and takes the ID
// that ProIdentity shows for this server's own key. That isn't confirmed again: the ID counts only if ProIdentity takes
// the signature, and an admin whose codes ProIdentity checks couldn't confirm anything at this moment.
func (s *Server) handleTestProIdentity(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"signing_key_id"`
	}
	if r.Method == http.MethodPost && r.ContentLength != 0 {
		if err := decode(r, &req); err != nil {
			jsonError(w, http.StatusBadRequest, "bad request")
			return
		}
	}
	full := claimsFrom(r).IsAdmin
	req.ID = strings.TrimSpace(req.ID)
	if req.ID != "" && !full {
		jsonError(w, http.StatusForbidden, "only a full admin can set up signed requests")
		return
	}
	if len(req.ID) > 200 {
		jsonError(w, http.StatusBadRequest, "this isn't the ID that ProIdentity shows")
		return
	}
	// Not tied to the page: whoever closes it must not leave half of it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 25*time.Second)
	defer cancel()
	a, found, err := s.checkProIdentity(ctx, req.ID)
	if err != nil {
		log.Printf("ProIdentity: %v", err)
		jsonError(w, http.StatusConflict, "this couldn't be checked. Enter the API key again, or see the server's log")
		return
	}
	out := describeProIdentity(a, found, req.ID)
	if !full {
		out.SigningKey = ""
	}
	jsonOK(w, out)
}

// POST /api/v1/admin/settings/proidentity/signing-key makes a new key pair. It counts once ProIdentity takes it; until
// then the present one goes on.
func (s *Server) handleNewSigningKey(w http.ResponseWriter, r *http.Request) {
	var proof admin.Proof
	if err := decode(r, &proof); err != nil {
		jsonError(w, http.StatusBadRequest, "bad request")
		return
	}
	if a := s.pushAccount(); !a.Sealed {
		jsonError(w, http.StatusConflict, "signed requests need the second encryption first")
		return
	}
	if !s.confirmAdmin(w, r, admin.ConfirmSettings, proof) {
		return
	}
	s.checking.Lock()
	defer s.checking.Unlock()
	a, err := pushauth.Read(s.db, s.key)
	if err == nil {
		a.Next = pushauth.NewSigner()
		err = a.Save(s.db, s.key)
	}
	if err != nil {
		log.Printf("ProIdentity: a new key for signed requests: %v", err)
		jsonError(w, http.StatusInternalServerError, "the key couldn't be stored")
		return
	}
	s.notify.SystemNow(r.Context(), notify.Event{Kind: notify.SettingsChanged, Actor: claimsFrom(r).Username, Note: "A new key for signed requests to ProIdentity was made."})
	jsonOK(w, map[string]string{"signing_key": a.Next.Public()})
}
