// Package phones asks people for an approval on their phone, through ProIdentity's API v2
// (docs/proidentity-api.md, section 4). Requests are encrypted (sealed.go).
//
// It only carries what a phone has signed. Whether that approves anything is for package
// approval, here and on the device: ProIdentity's word alone never counts.
//
// The API key is the one for signing in. A stolen one can ask people something and read public
// keys, and it opens nothing: what a device takes contains a value that only this device has made,
// and exactly the words of our server (docs/internal/first-terminal.md, stage 7).
package phones

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"proidentity/remote/approval"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Life is how long a person has to answer. It is short, because nobody can take a request back, and
// there is never a second one beside it.
const Life = 2 * time.Minute

var (
	// ErrUnsupported means that no phone of this person can answer. Nothing was sent.
	ErrUnsupported = errors.New("phones: no phone of this person can answer")
	// ErrUnsealed means that an answer wasn't encrypted by ProIdentity, so it counts for nothing.
	ErrUnsealed = errors.New("phones: this answer doesn't come from ProIdentity")
)

// Refused is a no of ProIdentity.
type Refused struct {
	Status  int           `json:"-"`
	Code    string        `json:"code"`
	Message string        `json:"message"`
	Wait    time.Duration `json:"-"`
}

// Error goes into our log, so what ProIdentity says stands there in quotation marks and is cut.
func (r *Refused) Error() string {
	return fmt.Sprintf("phones: %d %.200q: %.200q", r.Status, r.Code, r.Message)
}

type field struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

type signedRequest struct {
	Version   int      `json:"version"`
	Challenge string   `json:"challenge"`
	Fields    []field  `json:"fields"`
	KeyIDs    []string `json:"key_ids,omitempty"`
}

type question struct {
	User   string        `json:"user_id,omitempty"`
	Email  string        `json:"user_email,omitempty"`
	Title  string        `json:"context_title"`
	Life   int           `json:"expires_in"`
	Signed signedRequest `json:"signed_approval"`
}

// Asked is a request as ProIdentity has taken it.
type Asked struct {
	ID           string `json:"request_id"`
	User         string `json:"user_id"`
	Organisation string `json:"organisation_id"`
	Client       string `json:"client_id"`
	Status       string `json:"status"`
}

// Answers says whether this is the answer to exactly this request. A device can't know that, and only
// Control asks it.
func (a Asked) Answers(r approval.PhoneResult) bool {
	return r.Request == a.ID && r.Client == a.Client && r.Key.User == a.User && r.Key.Organisation == a.Organisation
}

// Ask sends a request to exactly these phones of a person, never to others, and never as an
// ordinary push. user is the person's ID at ProIdentity from the signed list.
func (c *Client) Ask(ctx context.Context, user string, r approval.PhoneRequest, keys []text.Hash) (Asked, error) {
	if len(keys) == 0 {
		return Asked{}, ErrUnsupported
	}
	q := question{User: user}
	for _, k := range keys {
		q.Signed.KeyIDs = append(q.Signed.KeyIDs, b64.EncodeToString(k[:]))
	}
	return c.ask(ctx, q, r)
}

// AskEmail is only for the first phone of a person: nobody knows the ID at ProIdentity yet. From
// then on it stands in the signed list, because an address can move to somebody else.
func (c *Client) AskEmail(ctx context.Context, email string, r approval.PhoneRequest) (Asked, error) {
	return c.ask(ctx, question{Email: email}, r)
}

func (c *Client) ask(ctx context.Context, q question, r approval.PhoneRequest) (a Asked, err error) {
	q.Title, q.Life, q.Signed.Version, q.Signed.Challenge = r.Title, int(Life/time.Second), 1, b64.EncodeToString(r.Challenge[:])
	for _, f := range r.Fields {
		q.Signed.Fields = append(q.Signed.Fields, field(f))
	}
	var said struct {
		Asked
		Code string `json:"code"`
	}
	err = c.call(ctx, http.MethodPost, "/api/v2/sp/auth-requests", q, &said)
	if no, ok := errors.AsType[*Refused](err); ok && no.Status == http.StatusNotFound {
		return a, ErrUnsupported
	} else if ok {
		said.Code = no.Code
	}
	switch said.Code { // the last three are for an address that ProIdentity doesn't know, if the key makes accounts by itself
	case "signed_approval_unsupported", "user_not_allowed", "user_created_needs_setup", "email_domain_not_trusted", "autocreate_not_configured":
		return a, ErrUnsupported
	}
	a = said.Asked
	if err == nil && (a.ID == "" || a.Status != "pending" || a.User == "" || q.User != "" && a.User != q.User) {
		err = errors.New("phones: ProIdentity has made no request")
	}
	return a, err
}

// Check tries the key with two calls that reach no phone, because they name a person whom nobody
// has. It gives one of papers.Phones…, and for the log what ProIdentity has said.
func (c *Client) Check(ctx context.Context) (state string, said error) {
	id := make([]byte, 16)
	rand.Read(id)
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80
	nobody := fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
	_, reads := c.Keys(ctx, nobody)
	_, asks := c.ask(ctx, question{User: nobody}, approval.PhoneRequest{Title: "Test", Fields: []approval.Field{{Label: "Test", Value: "test"}}})
	for _, err := range []error{reads, asks} {
		no, ok := errors.AsType[*Refused](err)
		switch {
		case err == nil || errors.Is(err, ErrUnsupported) || ok && no.Status == http.StatusNotFound:
		case !ok || no.Status == http.StatusTooManyRequests || no.Status >= 500:
			return papers.PhonesAway, err
		case no.Code == "unauthorized" || no.Code == "forbidden":
			return papers.PhonesRefused, err
		default:
			return papers.PhonesRights, err
		}
	}
	return papers.PhonesReady, nil
}

// Answer reads the answer to a request. nil: nobody has answered yet. An answer is only what a
// phone has signed. The caller checks it (approval.CheckPhone), also whether it is a yes.
func (c *Client) Answer(ctx context.Context, id string) (a *approval.PhoneAnswer, over bool, err error) {
	var s struct {
		ID     string `json:"request_id"`
		Status string `json:"status"`
		Signed *struct {
			Payload    papers.Bytes            `json:"payload"`
			Signatures []papers.PhoneSignature `json:"signatures"`
		} `json:"signed_approval"`
	}
	if err := c.call(ctx, http.MethodGet, "/api/v2/sp/auth-requests/"+url.PathEscape(id), nil, &s); err != nil {
		return nil, false, err
	}
	switch {
	case s.ID != id:
		return nil, false, errors.New("phones: the answer to another request")
	case s.Status == "pending":
		return nil, false, nil
	case s.Signed == nil:
		return nil, true, nil // it has run out
	}
	x := papers.PhoneApproval{Payload: s.Signed.Payload, Signatures: s.Signed.Signatures}.Answer()
	return &x, true, nil
}

// Key is the key of a phone, as ProIdentity lists it.
type Key struct {
	text.P256Key
	// Reset: it came after a reset of the account or a recovery, and no earlier phone has confirmed it. Only a
	// warning for whoever compares its code. That it is missing means nothing.
	Reset bool
}

// Keys are the active keys of a person's phones, as ProIdentity lists them. A key counts only if
// somebody has confirmed it here.
func (c *Client) Keys(ctx context.Context, user string) (list []Key, err error) {
	var a struct {
		User string `json:"user_id"`
		Keys []struct {
			Alg      string       `json:"alg"`
			Public   papers.Bytes `json:"public_key"`
			Status   string       `json:"status"`
			Hardware bool         `json:"hardware"`
			Via      string       `json:"registered_via"`
		} `json:"keys"`
	}
	if err := c.call(ctx, http.MethodGet, "/api/v2/sp/users/"+url.PathEscape(user)+"/approval-keys", nil, &a); err != nil {
		return nil, err
	}
	if a.User != user {
		return nil, errors.New("phones: the keys of another person")
	}
	for _, k := range a.Keys {
		if k.Alg != "ES256" || k.Status != "active" || !k.Hardware {
			continue
		}
		p, err := x509.ParsePKIXPublicKey(k.Public)
		if err != nil {
			return nil, fmt.Errorf("phones: %w", err)
		}
		key, err := sign.P256Of(p)
		if err != nil {
			return nil, err
		}
		list = append(list, Key{key, k.Via == "admin_reset" || k.Via == "recovery"})
	}
	return list, nil
}

// KeyOf is the key with which a new phone has answered. It isn't checked yet: access.NewPhone.
func (c *Client) KeyOf(ctx context.Context, user string, a approval.PhoneAnswer) (none Key, err error) {
	list, err := c.Keys(ctx, user)
	if err != nil {
		return none, err
	}
	for _, k := range list {
		id := approval.PhoneKey{Public: k.P256Key}.ID()
		for _, s := range a.Signatures {
			if s.KeyID == b64.EncodeToString(id[:]) {
				return k, nil
			}
		}
	}
	return none, ErrUnsupported
}

var b64 = base64.RawURLEncoding

// New is the client for ProIdentity itself.
func New(apiKey string) (*Client, error) {
	var roots []Root
	if err := json.Unmarshal(rootsFile, &roots); err != nil {
		return nil, err
	}
	return NewAt("https://verify.proidentity.cloud", roots, apiKey), nil
}

// NewAt is for the stand-in, too, which has root keys of its own.
func NewAt(base string, roots []Root, apiKey string) *Client {
	return &Client{base: base, roots: roots, apiKey: apiKey, web: &http.Client{Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}
