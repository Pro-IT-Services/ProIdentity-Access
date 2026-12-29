package request

import (
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"proidentity/remote/serverid"
)

// A permit names only a main domain that the company has registered itself: company.sk, company.co.uk. So whoever signs it sees at once whose it
// is, also with a free service that nobody here knows.

// Reason says why a domain can't stand in a permit. The app shows a text of its own language for it.
type Reason string

const (
	NoDomain Reason = "no-domain" // not a domain that somebody can register: an IP address, one word, an ending alone, or company.local
	Shared   Reason = "shared"    // many people share it: a free or dynamic name
)

func (r Reason) Error() string {
	if r == Shared {
		return "this is a shared address of a free service. It takes a domain of the company's own, or none: a server with only an IP address gets a permit, too"
	}
	return "this isn't a domain that a company can register, like company.com"
}

// Services that the public suffix list doesn't know as shared ones, and endings under which names were given away for nothing.
var (
	services = strings.Fields(`000webhostapp.com afraid.org amazonaws.com asuscomm.com azure.com bore.pub changeip.com chickenkiller.com cloudns.net co.nr
		contaboserver.net crabdance.com devtunnels.ms dlinkddns.com dynu.com endora.cz glitch.me homenet.org ignorelist.com info.tm jumpingcrab.com lhr.life
		loca.lt localhost.run localtest.me lvh.me minecraftnoob.com mooo.com mynetname.net nip.io onmicrosoft.com ovh.net pagekite.me playit.gg
		privatedns.org quickconnect.to serveo.net sharepoint.com sslip.io strangled.net tplinkdns.com traefik.me tunnel.site twilightparadox.com
		uk.to us.to wbs.cz weebly.com wordpress.com wz.cz xip.io your-server.de zrok.io zyns.com`)
	endings = []string{"cf", "ga", "gq", "ml", "tk"}
)

// Domain gives the main domain of what a person has typed: company.sk for vpn.company.sk or https://vpn.company.sk:8443. An error is a Reason.
func Domain(typed string) (string, error) {
	typed = strings.TrimPrefix(strings.TrimSpace(typed), "*.")
	if u, err := url.Parse(typed); err == nil && u.Host != "" {
		typed = u.Hostname()
	}
	name, err := serverid.Name(typed)
	if err != nil {
		return "", NoDomain
	}
	suffix, official := publicsuffix.PublicSuffix(name)
	if !official && strings.Contains(suffix, ".") || slices.Contains(endings, suffix) {
		return "", Shared
	}
	main, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil || !official || strings.HasSuffix(suffix, ".arpa") {
		return "", NoDomain
	}
	if first, _, _ := strings.Cut(main, "."); slices.Contains(services, main) || first == "webnode" { // webnode has it under many endings
		return "", Shared
	}
	return main, nil
}

// Shown is a domain as people read it. One with foreign letters stands there in both forms: letters of other scripts can look like those of a
// known name.
func Shown(domain string) string {
	if u, err := idna.Display.ToUnicode(domain); err == nil && u != domain {
		return u + " (" + domain + ")"
	}
	return domain
}
