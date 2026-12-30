package serverid_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"proidentity/remote/approval"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/relsig"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/serverid"
	"proidentity/remote/serverid/permittest"
	"proidentity/remote/sign"
	"proidentity/remote/text"
	"proidentity/remote/webauthn"
)

const thePage = "https://permits.example.com"

func own(pages ...*permittest.Page) serverid.Keys {
	k := serverid.Keys{Release: by.Release}
	for _, p := range pages {
		k.Own = append(k.Own, p.Public)
	}
	return k
}

func webSignature(authData, clientData, signature []byte) webauthn.Signature {
	return webauthn.Signature{AuthData: authData, ClientData: clientData, Signature: signature}
}

// Permits from the owner's page count beside those of the release key: both security keys, each with the machine's half.
func TestPage(t *testing.T) {
	first, reserve, stranger := permittest.NewPage(t, thePage), permittest.NewPage(t, thePage), permittest.NewPage(t, thePage)
	keys, b := own(first, reserve), vectors.Must(text.Bytes(permit(nil)))
	server := serverid.Server{MainKeys: []text.Fingerprint{key("main")}, List: 3}
	for name, c := range map[string]struct {
		s    *text.Signed
		want error
	}{
		"the first": {first.Sign(b), nil}, "the reserve": {reserve.Sign(b), nil}, "the release key": {signed("release key", permit(nil)), nil},
		"somebody else's page": {stranger.Sign(b), serverid.BadPermit},
	} {
		// As it goes to the customer, through a file.
		var s text.Signed
		if err := json.Unmarshal(vectors.Must(json.Marshal(c.s)), &s); err != nil {
			t.Fatal(err)
		}
		server.Permit = &s
		if p, err := serverid.Judge(keys, server, time.Unix(noon, 0)); err != c.want || err == nil && serverid.MayGo("vpn.example.com", p) != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := by.Open(*first.Sign(b)); err == nil {
		t.Error("counts without being built in")
	}
	// Both halves, and those of the same key.
	mixed := *first.Sign(b)
	mixed.PQ = reserve.Sign(b).PQ
	if _, err := keys.Open(mixed); err == nil {
		t.Error("the security key alone, with the half of another machine")
	}
	// A page that somebody only tries out, or one without a name of its own.
	for _, page := range []string{"http://localhost:8470", "https://localhost", "http://permits.example.com", "https://192.168.1.10"} {
		trial := permittest.NewPage(t, page)
		if _, err := own(trial).Open(*trial.Sign(b)); err == nil {
			t.Error("counts:", page)
		}
	}
	// Whoever has two of them told apart.
	if first.Public.ID() == reserve.Public.ID() || len(first.Public.ID()) != 19 {
		t.Error(first.Public.ID())
	}
}

// Every kind of signature that the security key and the machine of the page can ever make, each read as every other one. Even the worst case: the
// very key for permits signs, and the machine puts its half under it.
func TestEveryKindOnThePage(t *testing.T) {
	p := permittest.NewPage(t, thePage)
	keys := own(p)
	good, other := vectors.Must(text.Bytes(permit(nil))), vectors.Must(text.Bytes(permit(func(p *text.PermitServer) { p.Number = 13 })))
	sum := sha256.Sum256(good)
	random := vectors.Seed("sign-in")
	change := func(f func(*softkey.Key)) *softkey.Key { k := *p.Key; f(&k); return &k }
	private := vectors.Key("the same key, outside of a browser").Classic.(*ecdsa.PrivateKey)

	register, _ := p.Key.RegisterOn(thePage, sum[:])
	for name, s := range map[string]*text.Signed{
		"a sign-in to this page":            p.With(good, webSignature(p.Key.SignOn(thePage, random[:]))),
		"another permit":                    p.With(good, webSignature(p.Key.SignOn(thePage, func() []byte { s := sha256.Sum256(other); return s[:] }()))),
		"a registration":                    p.With(good, webSignature(p.Key.SignClientData(register))),
		"on a page below":                   p.With(good, webSignature(p.Key.SignOn("https://evil.permits.example.com", sum[:]))),
		"on another page":                   p.With(good, webSignature(change(func(k *softkey.Key) { k.Name = "evil.example" }).SignOn("https://evil.example", sum[:]))),
		"another page that says it is this": p.With(good, webSignature(change(func(k *softkey.Key) { k.Name = "evil.example" }).SignOn(thePage, sum[:]))),
		"in our app, under its name":        p.With(good, webSignature(change(func(k *softkey.Key) { k.Name = approval.Names[0] }).SignOn(thePage, sum[:]))),
		"without PIN":                       p.With(good, webSignature(change(func(k *softkey.Key) { k.Flags = 1 }).SignOn(thePage, sum[:]))),
		"without a touch":                   p.With(good, webSignature(change(func(k *softkey.Key) { k.Flags = 4 }).SignOn(thePage, sum[:]))),
		"the text itself as challenge":      p.With(good, webSignature(p.Key.SignOn(thePage, good))),
		"no security key":                   {Text: good, PQ: p.Sign(good).PQ, Classic: vectors.Must(ecdsa.SignASN1(rand.Reader, private, sum[:]))},
		"no machine":                        {Text: good, Classic: p.Sign(good).Classic},
		"other working keys as text":        p.Sign(vectors.Must(text.Bytes(text.PaperTest{PaperHead: text.PaperHead{MainKey: key("main"), Number: 1, Made: noon}, Random: text.Random{1}}))),
		"an app release as text":            p.Sign([]byte("proidentity-app-release-v1\n")),
	} {
		if _, err := keys.Open(*s); err == nil {
			t.Error("passes as a permit:", name)
		}
	}
	if _, err := keys.Open(*p.Sign(good)); err != nil {
		t.Fatal(err)
	}

	// And nothing of it passes as anything else, even if the machine's half were that of the release key and of the main key.
	s := p.Sign(good)
	seed := vectors.Seed("ed25519")
	release := relsig.Public{Ed25519: ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey), MLDSA65: p.Public.Keys.PQ[:]}
	sigs := func(s *text.Signed) string {
		return "key " + release.ID() + "\n" + relsig.Line("ed25519", s.Classic) + relsig.Line("mldsa65", s.PQ[:]) + relsig.Line("keys-text", s.Text) + relsig.Line("keys-ed25519", s.Classic) +
			relsig.Line("keys-mldsa65", s.PQ[:]) + relsig.Line("pub-ed25519", release.Ed25519) + relsig.Line("pub-mldsa65", release.MLDSA65)
	}
	at := time.Unix(noon, 0)
	texts := map[string][]byte{"permit": good, "list": relsig.ListText(2, at, release)}
	for name, r := range map[string]relsig.Release{"app": {Label: relsig.AppRelease, System: "windows-amd64"}, "server": {Label: relsig.ServerRelease, System: "linux-amd64"}} {
		r.Version, r.Date, r.File, r.Size, r.SHA256, r.MinOS = "0.9.0", at, "x", 1, strings.Repeat("0", 64), "10.0"
		texts[name] = vectors.Must(r.Text())
	}
	a := relsig.AgentRelease{Version: "0.9.0", Oldest: "0.0.0", MinWindows: "10.0", Date: at}
	for _, system := range relsig.AgentSystems {
		a.Files = append(a.Files, relsig.AgentFile{System: system, File: system, Size: 1, SHA256: strings.Repeat("0", 64)})
	}
	texts["agent"] = vectors.Must(a.Text())
	for signedAs, b := range texts {
		x := p.Sign(b)
		k := func() *relsig.Keys { return &relsig.Keys{Release: release, Offline: release} }
		for readAs, err := range map[string]error{
			"app":    func() error { _, err := k().Check(relsig.AppRelease, "windows-amd64", b, sigs(x)); return err }(),
			"server": func() error { _, err := k().Check(relsig.ServerRelease, "linux-amd64", b, sigs(x)); return err }(),
			"agent":  func() error { _, err := k().CheckAgent(b, sigs(x)); return err }(),
		} {
			if err == nil {
				t.Errorf("signed on the page as %s, passes as %s", signedAs, readAs)
			}
		}
		if took, _ := k().Take(sigs(x)); took {
			t.Error("passes as a list of keys:", signedAs)
		}
		if _, err := keys.Open(*x); (err == nil) != (signedAs == "permit") {
			t.Error("read as a permit:", signedAs, err)
		}
		if _, err := sign.Open[text.PermitServer](p.Public.Keys, *x); err == nil {
			t.Error("passes as a text of remote management:", signedAs)
		}
	}
	// As an approval with this very security key.
	record := p.Key.Record("ann")
	id := vectors.Must(record.ID())
	v := text.ApprovalRegisterKey{Server: vectors.ID("server"), Person: "ann", Username: "Ann"}
	web := vectors.Must(webauthn.Read(s.Classic))
	if _, _, err := approval.Check([]approval.Key{record}, v, approval.Signature{Key: id, AuthData: web.AuthData, Signature: web.Signature}); err == nil {
		t.Error("passes as an approval")
	}
}

// The file for the next version: keys, what was taken back, and the permits of a lost security key.
func TestFromPage(t *testing.T) {
	first, lost := permittest.NewPage(t, thePage), permittest.NewPage(t, thePage)
	old, thief := lost.Sign(vectors.Must(text.Bytes(permit(nil)))), lost.Sign(vectors.Must(text.Bytes(permit(func(p *text.PermitServer) { p.Number = 14 }))))
	sum := sha256.Sum256(old.Text)
	f := serverid.FromPage{Keys: []serverid.PageKey{first.Public}, Withdrawn: []uint64{13}, Earlier: []string{hex.EncodeToString(sum[:])}}
	serverid.SetFromPage(t, string(vectors.Must(json.Marshal(f))))
	k := serverid.PermitKey()
	if _, err := k.Open(*old); err != nil {
		t.Error("the customers of a lost security key lose their permits:", err)
	}
	if _, err := k.Open(*thief); err == nil {
		t.Error("a stolen security key still gives permits")
	}
	server := serverid.Server{MainKeys: []text.Fingerprint{key("main")}, List: 3, Permit: first.Sign(vectors.Must(text.Bytes(permit(func(p *text.PermitServer) { p.Number = 13 }))))}
	if _, err := serverid.Judge(k, server, time.Unix(noon, 0)); err != serverid.Withdrawn {
		t.Error(err)
	}
	for len(f.Keys) <= serverid.MaxOwn {
		f.Keys = append(f.Keys, first.Public)
	}
	serverid.SetFromPage(t, string(vectors.Must(json.Marshal(f))))
	if len(serverid.PermitKey().Own) != 0 {
		t.Error("more than four")
	}
}
