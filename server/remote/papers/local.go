package papers

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"proidentity/remote/text"
)

// The local way to a server: its private port. Whoever comes there without a certificate, but asks for a web page, reaches the calls that agents
// have on 443, and nothing else (relay, Control). So nobody needs another port, and the web address, with DNS, a proxy and the internet on the
// way, is only for whoever doesn't get there. Installers and lines carry these addresses, and whoever was let in hears of them with its
// certificates.
//
// Another computer may have such an address in another network, for example in a hotel. So nobody asks anything there before the server has
// proven itself (Here): with its settings key, for the very certificate of this HTTPS connection. A stranger hears a random number.

// MostLocal is how many of them an installer carries. Its name has to stay short.
const MostLocal = 3

// ForInstaller chooses them from the addresses of the relay ("192.0.2.10:7443"), which has one port at all of them.
func ForInstaller(relay []string) (list []netip.AddrPort) {
	for _, s := range relay {
		if a, err := netip.ParseAddrPort(s); err == nil && a.Addr().Is4() && Near(a.Addr()) && !slices.Contains(list, a) && len(list) < MostLocal && (len(list) == 0 || a.Port() == list[0].Port()) {
			list = append(list, a)
		}
	}
	return list
}

// localMark begins the last part of a LineCode, if it carries local addresses. No other part begins with it: they are hexadecimal.
const localMark = "l"

// WithLocal puts them behind a LineCode, also behind one WithSecret. An agent before 0.8.1 doesn't take such a code, so it is only for
// installers of a server that has the local place, and with it the newer agent.
func WithLocal(lineCode string, at []netip.AddrPort) string {
	if len(at) == 0 {
		return lineCode
	}
	b := binary.BigEndian.AppendUint16(nil, at[0].Port())
	for _, a := range at {
		b = append(b, a.Addr().AsSlice()...)
	}
	return lineCode + "-" + localMark + hex.EncodeToString(b)
}

func readLocal(s string) (list []string, err error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) < 6 || len(b) > 2+4*MostLocal || len(b)%4 != 2 {
		return nil, errors.New("papers: these aren't local addresses")
	}
	for at := range slices.Chunk(b[2:], 4) {
		a := netip.AddrFrom4([4]byte(at))
		if !Near(a) && !a.IsLoopback() { // the latter only with a server for tests (agent)
			return nil, errors.New("papers: the code leads to the internet")
		}
		list = append(list, netip.AddrPortFrom(a, binary.BigEndian.Uint16(b)).String())
	}
	return list, nil
}

// Local are the local addresses in a LineCode.
func Local(lineCode string) []string {
	p, _ := readLineCode(lineCode)
	return p.local
}

// Here is GET /api/v1/remote/agent/here at a local address.
type Here struct {
	AgentServer
	Proof text.Signed `json:"proof"` // text.AnswerHere
}

func hereFor(key string, random text.Random) text.Hash {
	h := hmac.New(sha256.New, []byte(strings.ToUpper(key)))
	h.Write([]byte("proidentity-access who is here "))
	h.Write(random[:])
	return text.Hash(h.Sum(nil))
}

// HereQuery stands behind the address of that call. lineCode names the server that is looked for, but only that server can read its name in
// this: to anybody else each question looks new.
func HereQuery(lineCode string, random text.Random) (string, error) {
	p, err := readLineCode(lineCode)
	return HereQueryOf(p.key, random), err
}

// HereQueryOf is the same for whoever has text.ListCode of the main key.
func HereQueryOf(key string, random text.Random) string {
	f := hereFor(key, random)
	return "?random=" + hex.EncodeToString(random[:]) + "&for=" + hex.EncodeToString(f[:])
}

// AsksHere is the server's side: whoever asks knows the code of its main key. h has what belongs to this question.
func AsksHere(q url.Values, mainKey text.Pair) (h text.AnswerHead, ok bool) {
	r, e1 := hex.DecodeString(q.Get("random"))
	f, e2 := hex.DecodeString(q.Get("for"))
	sum, e3 := text.Sum(text.KeyMain{Keys: mainKey})
	if errors.Join(e1, e2, e3) != nil || len(r) != len(h.Random) {
		return h, false
	}
	h.Random = text.Random(r)
	h.Keys = hereFor(text.ListCode(sum), h.Random)
	return h, hmac.Equal(f, h.Keys[:])
}

// OpenHere says whether it was this server that has answered. key is as in HereQueryOf, and certificate the one of the connection over which the answer has come.
func OpenHere(w Working, key string, random text.Random, h Here, certificate text.Hash) error {
	a, err := OpenAnswer[text.AnswerHere](w, hereFor(key, random), random, h.Proof)
	if err == nil && a.Certificate != certificate {
		err = errors.New("papers: the answer was passed on by somebody else")
	}
	return err
}
