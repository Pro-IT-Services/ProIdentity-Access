package pushauth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/jmoiron/sqlx"

	"proidentity/internal/storagekey"
)

// Account is what this server has for ProIdentity: the API key that somebody has entered, and how to use it.
type Account struct {
	APIKey string
	Protection
}

// Protection stays in the database, encrypted like the API key. It follows what ProIdentity itself has said (Check):
//
//   - Sealed: ProIdentity has answered an encrypted request with this API key. From then on nothing goes another way,
//     whatever comes back. Otherwise somebody in between could block the encrypted requests and get the others. Only
//     another API key begins anew.
//   - Signer signs every request as long as ProIdentity demands a signature. That it doesn't, or that it takes another
//     pair, counts only from an encrypted answer.
type Protection struct {
	For    string `json:"for"` // which API key Sealed belongs to
	Sealed bool   `json:"sealed"`
	Signer Signer `json:"signer,omitzero"`
	// Next is a pair that ProIdentity doesn't take, or not yet.
	Next Signer `json:"next,omitzero"`
}

func nameOf(apiKey string) string {
	sum := sha256.Sum256([]byte("proidentity-access api key " + apiKey))
	return hex.EncodeToString(sum[:16])
}

func secret(db sqlx.Queryer, key *storagekey.Key, name string) (string, error) {
	var stored string
	err := sqlx.Get(db, &stored, "SELECT `value` FROM settings WHERE `key`=?", name)
	if errors.Is(err, sql.ErrNoRows) || err == nil && stored == "" {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	plain, err := key.Open(storagekey.Setting, name, stored)
	return string(plain), err
}

// ErrProtection means that nobody knows any more how the API key was used, because what stands in the database can't be
// used. Check begins anew then. A database that doesn't answer is another error, and nothing may be changed after it.
var ErrProtection = errors.New("the stored protection of the ProIdentity API key can't be read")

// Read is the account as it stands in the database now. Without an API key it has an empty one.
func Read(db sqlx.Queryer, key *storagekey.Key) (a Account, err error) {
	if a.APIKey, err = secret(db, key, storagekey.PushAPIKey); err != nil || a.APIKey == "" {
		return Account{}, err
	}
	kept, err := secret(db, key, storagekey.PushProtection)
	switch {
	case errors.Is(err, storagekey.ErrDamaged) || errors.Is(err, storagekey.ErrReadable):
	case err != nil:
		return Account{}, err
	case kept != "":
		err = json.Unmarshal([]byte(kept), &a.Protection)
	}
	if err != nil {
		return Account{APIKey: a.APIKey}, fmt.Errorf("%w: %w", ErrProtection, err)
	}
	if a.For != nameOf(a.APIKey) {
		a.For, a.Sealed = nameOf(a.APIKey), false
	}
	return a, nil
}

// Save keeps the protection. The API key is stored where somebody enters it.
func (a Account) Save(db sqlx.Execer, key *storagekey.Key) error {
	a.For = nameOf(a.APIKey)
	b, err := json.Marshal(a.Protection)
	if err != nil {
		return err
	}
	stored, err := key.Seal(storagekey.Setting, storagekey.PushProtection, b)
	if err != nil {
		return err
	}
	_, err = db.Exec("INSERT INTO settings (`key`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value`=VALUES(`value`)", storagekey.PushProtection, stored)
	return err
}

// Found is how ProIdentity has taken the harmless calls of Check. Nil means that it takes such requests.
type Found struct {
	Push, Notifications error
	Encrypted           error // why nothing can go encrypted
	Demanded            bool  // ProIdentity wants every request signed
}

// Works says whether the key can be used for anything.
func (f Found) Works() bool { return f.Push == nil || f.Notifications == nil }

func (f Found) first() error {
	if f.Works() {
		return nil
	}
	return f.Push
}

// checkLimit is for one way. Three of them fit into the time that a page waits.
const checkLimit = 6 * time.Second

// Check finds out how ProIdentity takes requests with this API key: signed, encrypted, or only the old way. It reads a
// request and a notification that don't exist, so it reaches nobody. id is what somebody says that ProIdentity shows
// for the pair in Next, or "". Whatever Check returns counts from now on.
func (c *Cloud) Check(ctx context.Context, a Account, id string) (Account, Found) {
	try := func(sealed bool, s Signer) (f Found) {
		ctx, cancel := context.WithTimeout(ctx, checkLimit)
		defer cancel()
		k := c.Client(Account{APIKey: a.APIKey, Protection: Protection{Sealed: sealed, Signer: s}})
		k.asks, k.known = true, a.Sealed
		f.Push = k.takes(ctx, "/sp/auth-requests/")
		if f.Notifications = f.Push; !errors.Is(f.Push, ErrNoAnswer) {
			f.Notifications = k.takes(ctx, "/sp/notifications/")
		}
		return f
	}
	f := try(true, Signer{})
	no, _ := AsAPIError(f.first())
	switch {
	case f.Works(): // without a signature, so ProIdentity has no pair of ours, or no longer
		a.Sealed = true
		if a.Signer != (Signer{}) {
			if a.Next == (Signer{}) {
				a.Next = a.Signer
			}
			a.Signer = Signer{}
		}
	case no != nil && no.Sealed && asksProof(no):
		a.Sealed = true
		next := a.Next
		if id != "" {
			next.ID = id
		}
		for _, s := range []Signer{next, a.Signer} {
			if s.ID == "" || s.Seed == "" {
				continue
			}
			g := try(true, s)
			no, refused := AsAPIError(g.first())
			if refused && (no.Status == http.StatusUnauthorized || no.Status == http.StatusBadRequest) {
				continue // the API key was right a moment ago, so it is this signature
			}
			f = g
			if g.Works() { // only then: with any other answer nobody knows whether the ID is right, and the pair before it goes on
				if s == next {
					a.Next = Signer{}
				}
				a.Signer = s
			}
			if g.Works() || !refused { // without an answer the other pair gets none either
				break
			}
		}
		f.Demanded = true
	case !a.Sealed:
		why := f.first()
		f = try(false, Signer{})
		f.Encrypted = why
	}
	return a, f
}

// takes says whether the key is accepted for a part of the API. There is no call for that, so it reads an ID that
// doesn't exist: "not found" means yes.
func (c *Client) takes(ctx context.Context, path string) error {
	err := c.Call(ctx, http.MethodGet, path+"00000000-0000-0000-0000-000000000000", nil, nil)
	if no, ok := AsAPIError(err); ok && no.Status == http.StatusNotFound && (no.Code == "not_found" || no.Code == "") && no.Sealed != c.plain {
		return nil
	}
	return err
}

// Explain is for an administrator: what is wrong, and what to do.
func Explain(err error) string {
	const panel = "In ProIdentity's panel, open the key, Protection, "
	no, refused := AsAPIError(err)
	switch {
	case errors.Is(err, ErrClock):
		return "This server's clock is wrong. Set it right, then try again."
	case errors.Is(err, ErrUnsealed):
		return "Something between this server and ProIdentity changes the answers, such as a web filter that opens HTTPS: make an exception there for verify.proidentity.cloud. " +
			"Or the key isn't on \"Extra\" in ProIdentity's panel, or this server's clock is wrong."
	case !refused:
		return "ProIdentity can't be reached from this server."
	case asksProof(no):
		return "ProIdentity wants every request signed, and doesn't take this server's signature. Quickest way out: " + panel +
			"\"Your own keys\", remove the key. Then everything works again within a minute, and signed requests can be set up anew here."
	case no.Code == "sealed_clock":
		return "This server's clock is wrong by more than an hour. Set it right, then try again."
	case no.Code == "api_v2_required" || no.Code == "sealed_required":
		return "This key takes only encrypted requests, and those from this server aren't accepted. " + panel + "and choose \"Extra\"."
	case no.Code == "address_not_allowed":
		seen := ""
		for _, word := range strings.FieldsFunc(no.Message, func(r rune) bool { return strings.ContainsRune(" ,;()[]\"'", r) }) {
			if a, err := netip.ParseAddr(strings.TrimRight(word, ".")); err == nil {
				seen = " (" + a.String() + ")"
			}
		}
		return "The key may not be used from this server's address" + seen + ". " + panel + "and add this server's public address under \"Allowed addresses\", or clear the list."
	case no.Code == "capability_missing":
		return "The key doesn't have this right. Turn it on for the key in ProIdentity's panel."
	case no.Code == "plan_feature_missing":
		return "The ProIdentity plan doesn't include this."
	case no.Code == "quota_exceeded":
		return "The ProIdentity plan's notifications for this month are used up."
	case no.Code == "user_not_allowed":
		return "The key's access list at ProIdentity doesn't include this person."
	case no.Status == http.StatusUnauthorized:
		return "ProIdentity doesn't accept this API key. Was it replaced there? Then enter the new one."
	case no.Code == "forbidden":
		return "ProIdentity refuses this API key. Is it switched off in ProIdentity's panel?"
	case no.Status == http.StatusTooManyRequests:
		return "ProIdentity has too many requests right now."
	case no.Status >= 500:
		return "ProIdentity has a problem right now."
	}
	return fmt.Sprintf("ProIdentity refused it (%d %.60q).", no.Status, no.Code)
}
