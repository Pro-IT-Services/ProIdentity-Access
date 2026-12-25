package api

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"proidentity/internal/pushauth"
)

// trouble is why ProIdentity couldn't be asked, or why nothing was sent: what to
// tell the person, and the status to answer with.
//
// The apps up to 0.7.37 show the message of a 4xx, and a message of their own for
// a 5xx. The desktop app shows "invalid code" for every message about a code that
// has "2FA" or "totp" in it, so these texts have neither.
type trouble struct {
	message string
	reason  string // for the log and the audit log
	status  int
	retry   time.Duration // with a 429
}

// write answers with the message itself, which jsonError hides for a 5xx: that
// is for this server's own errors.
func (t *trouble) write(w http.ResponseWriter) {
	if t.status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", retryAfter(time.Now().Add(t.retry)))
	}
	writeJSON(w, t.status, map[string]string{"error": t.message})
}

// errNotSetUp: a person's codes are in the ProIdentity app, and this server has
// no key any more to check them with.
var errNotSetUp = errors.New("no ProIdentity API key")

// errSecretUnusable: the person's stored secret isn't one that this server
// encrypted for them, so no code can be checked with it.
var errSecretUnusable = errors.New("the stored secret can't be used")

// askTrouble explains why there is no answer to a question about a person, mostly
// because ProIdentity gave none. so is what that means for them ("your code couldn't be checked").
func askTrouble(err error, so string) *trouble {
	t := &trouble{status: http.StatusServiceUnavailable}
	wait, limited := pushauth.RateLimited(err)
	apiErr, refused := pushauth.AsAPIError(err)
	why, then := "", ""
	switch {
	case limited:
		t.status, t.retry, t.reason = http.StatusTooManyRequests, wait, "rate_limited"
		why, then = "ProIdentity has too many requests right now", "Wait "+minutes(wait)+" and try again."
	case errors.Is(err, errNotSetUp):
		t.reason = "not_set_up"
		why, then = "This server isn't connected to ProIdentity", "Ask your administrator."
	case errors.Is(err, errSecretUnusable):
		t.reason = "secret_unusable"
		why, then = "This server can't use what it has stored for your account", "Tell your administrator."
	case !refused:
		t.reason = "unreachable"
		why, then = "ProIdentity can't be reached right now", "Try again in a few minutes."
	case apiErr.Code == "user_not_allowed":
		t.reason = apiErr.Code
		why, then = "This server isn't allowed to ask ProIdentity about your account", "Ask your administrator."
	case apiErr.Status == http.StatusNotFound && apiErr.Code == "not_found":
		t.reason = "not_member"
		why, then = "Your email address isn't a member of the ProIdentity organisation", "Ask your administrator."
	case apiErr.Status == http.StatusUnauthorized || apiErr.Status == http.StatusForbidden:
		t.reason = "key_refused"
		why, then = "ProIdentity refused this server's request", "Tell your administrator."
	default:
		t.reason = "service_error"
		why, then = "ProIdentity has a problem right now", "Try again in a few minutes."
	}
	t.message = why + ", so " + so + ". " + then
	return t
}

// minutes is how long to wait, for people.
func minutes(d time.Duration) string {
	if m := int((d + time.Minute - 1) / time.Minute); m > 1 {
		return strconv.Itoa(m) + " minutes"
	}
	return "a minute"
}

// describe is err for the log. ProIdentity's own words may repeat what was sent
// to it, such as a code, so only its status and error code are written.
func describe(err error) string {
	if apiErr, ok := pushauth.AsAPIError(err); ok {
		return "HTTP " + strconv.Itoa(apiErr.Status) + " " + strconv.Quote(apiErr.Code)
	}
	return err.Error()
}
