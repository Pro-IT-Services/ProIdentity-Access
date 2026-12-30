// Package request is what a customer sends to whoever gives permits. Only the app, relsign and the owner's page for permits have it: which domains a permit
// may name is looked at before one is signed, and never by an agent, whose lists would get old.
package request

import (
	"bytes"
	"encoding/json"
	"errors"

	"proidentity/remote/serverid"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Request asks for a permit. The app makes it from the main key and the list number that it
// remembers itself, never from what a server or the panel says: a hacked server would put its
// own key there. It isn't signed. Whoever gives the permit compares Code with the customer by
// phone, and checks that the domain belongs to this company.
type Request struct {
	Format       string    `json:"format"`
	Organisation string    `json:"organisation"`
	Domain       *string   `json:"domain,omitempty"` // as Domain gives it. None: the server has only an IP address
	MainKey      text.Pair `json:"main_key"`
	List         uint64    `json:"list"` // number of the newest list of working keys
	// Pages are the codes of the owner's keys that this app takes permits from (serverid.PageKey.ID), so he sees whether a permit from his page would
	// count there. An app before 0.8.1 names none.
	Pages []string `json:"pages,omitempty"`
}

const format = "proidentity-permit-request-1"

// Bytes is the file that the person sends.
func (r Request) Bytes() ([]byte, error) {
	r.Format, r.Pages = format, nil
	for _, k := range serverid.PermitKey().Own {
		r.Pages = append(r.Pages, k.ID())
	}
	if err := r.check(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	return append(b, '\n'), err
}

func Read(b []byte) (r Request, err error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil || d.More() {
		return Request{}, errors.Join(errors.New("this isn't a request for a permit"), err)
	}
	return r, r.check()
}

func (r Request) check() error {
	if r.Format != format || r.List == 0 {
		return errors.New("this isn't a request for a permit, or its list of working keys is missing")
	}
	if r.Domain != nil {
		if d, err := Domain(*r.Domain); err != nil {
			return err
		} else if d != *r.Domain {
			return errors.New("the request names something else than a main domain")
		}
	}
	_, _, err := sign.Parse(r.MainKey)
	return errors.Join(err, text.CheckName(r.Organisation))
}

// Code is the main key's short code, which the app of every admin shows too.
func (r Request) Code() (string, error) {
	h, err := text.Sum(text.KeyMain{Keys: r.MainKey})
	return text.ShortCode(h), err
}
