package request_test

import (
	"reflect"
	"strings"
	"testing"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/serverid"
	"proidentity/remote/serverid/request"
	"proidentity/remote/text"
)

func TestRequest(t *testing.T) {
	want := request.Request{Organisation: "Príklad s.r.o.", Domain: new("example.com"), MainKey: vectors.Pair("main"), List: 3}
	b := vectors.Must(want.Bytes())
	got, err := request.Read(b)
	want.Format = "proidentity-permit-request-1"
	for _, k := range serverid.PermitKey().Own { // the owner's page, as far as this version has keys of it
		want.Pages = append(want.Pages, k.ID())
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v, %v", got, err)
	}
	// The code that the app shows for this main key.
	if c := vectors.Must(got.Code()); c != text.ShortCode(vectors.Must(text.Sum(text.KeyMain{Keys: vectors.Pair("main")}))) {
		t.Errorf("code %s", c)
	}

	only := want
	if only.Domain = nil; len(vectors.Must(only.Bytes())) == 0 {
		t.Error("a server with only an IP address can't ask")
	}

	broken := vectors.Pair("main")
	broken.Classic[90] ^= 1
	for name, change := range map[string]func(*request.Request){
		"no list":              func(r *request.Request) { r.List = 0 },
		"no organisation":      func(r *request.Request) { r.Organisation = "" },
		"hidden characters":    func(r *request.Request) { r.Organisation = "Bank\u202e" },
		"a public suffix":      func(r *request.Request) { r.Domain = new("co.uk") },
		"nobody's name":        func(r *request.Request) { r.Domain = new("company.local") },
		"a free service":       func(r *request.Request) { r.Domain = new("company.duckdns.org") },
		"below the domain":     func(r *request.Request) { r.Domain = new("vpn.example.com") },
		"main key isn't a key": func(r *request.Request) { r.MainKey = broken },
	} {
		r := want
		change(&r)
		if _, err := r.Bytes(); err == nil {
			t.Errorf("made: %s", name)
		}
	}
	s := string(b)
	for name, bad := range map[string]string{
		"empty": "", "another format": strings.Replace(s, "request-1", "request-2", 1), "unknown field": strings.Replace(s, `"list"`, `"until": 1, "list"`, 1),
		"something behind it": s + "{}", "hidden characters": strings.Replace(s, "Príklad", `Pr\u200bíklad`, 1), "no list": strings.Replace(s, `"list": 3`, `"list": 0`, 1),
	} {
		if _, err := request.Read([]byte(bad)); err == nil {
			t.Errorf("read: %s", name)
		}
	}
}

// Which domains a permit may name: only the main domain that a company has registered itself.
func TestDomain(t *testing.T) {
	const none, shared = "none", "shared"
	for typed, want := range map[string]string{
		"example.com": "example.com", " *.Example.com ": "example.com", "example.com.": "example.com", "vpn.example.com": "example.com", "https://a.b.example.com:8443/remote": "example.com",
		"company.sk": "company.sk", "vpn.company.co.uk": "company.co.uk", "príklad.sk": "xn--prklad-4va.sk", "firma.com.pl": "firma.com.pl",
		// An ending alone, what nobody can register, and what isn't a name.
		"sk": none, "com": none, "co.uk": none, "": none, "server": none, "company.local": none, "server.company.lan": none, "server.internal": none, "router.home.arpa": none,
		"192.168.1.10": none, "https://203.0.113.7": none, "0x7f.1": none, "::1": none, "two words.com": none, "a@b.com": none,
		// Free, dynamic and shared names: from the public suffix list, and from our own one.
		"company.duckdns.org": shared, "duckdns.org": shared, "company.ddns.net": shared, "company.synology.me": shared, "company.myqnapcloud.com": shared, "company.github.io": shared,
		"x.ngrok-free.app": shared, "x.trycloudflare.com": shared, "company.azurewebsites.net": shared, "vpn.company.no-ip.org": shared,
		"company.mooo.com": shared, "mooo.com": shared, "a.b.us.to": shared, "x.westeurope.cloudapp.azure.com": shared, "1a2b.sn.mynetname.net": shared, "10.0.0.1.nip.io": shared,
		"company.webnode.sk": shared, "webnode.page": shared, "x.loca.lt": shared, "company.tk": shared, "vpn.company.ml": shared, "company.gq": shared,
	} {
		got, err := request.Domain(typed)
		if err != nil {
			got = map[error]string{request.NoDomain: none, request.Shared: shared}[err]
		}
		if got != want {
			t.Errorf("%q: %q, expected %q", typed, got, want)
		}
	}
	if got := request.Shown("xn--prklad-4va.sk"); got != "príklad.sk (xn--prklad-4va.sk)" {
		t.Error(got)
	}
	if got := request.Shown("example.com"); got != "example.com" {
		t.Error(got)
	}
}
