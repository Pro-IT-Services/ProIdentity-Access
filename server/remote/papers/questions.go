package papers

import (
	"errors"

	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// OpenJoin reads the first question of a device. The keys in it have signed it themselves,
// so it proves only that the sender has them. Whether they are the right device's is what a
// person compares: text.ShortCode of their keys hash.
func OpenJoin(mainKey text.Fingerprint, s text.Signed) (q text.QuestionJoin, keys text.KeyAgent, err error) {
	if q, err = text.Read[text.QuestionJoin](s.Text); err != nil {
		return q, keys, err
	}
	keys = text.KeyAgent{MainKey: q.MainKey, Keys: q.Public, HPKE: q.HPKE, WireGuard: q.WireGuard}
	sum, err := text.Sum(keys)
	if err != nil {
		return q, keys, err
	}
	if q.MainKey != mainKey {
		return q, keys, ErrOtherServer
	}
	if q.Keys != sum {
		return q, keys, errors.New("papers: the question names other keys than its own")
	}
	_, err = sign.Open[text.QuestionJoin](q.Public, s)
	return q, keys, err
}

// OpenQuestion reads any later question. keysOf finds the public keys of a known device by
// its keys hash.
func OpenQuestion[Q text.Question](mainKey text.Fingerprint, s text.Signed, keysOf func(text.Hash) (text.Pair, bool)) (q Q, err error) {
	if q, err = text.Read[Q](s.Text); err != nil {
		return q, err
	}
	if q.Head().MainKey != mainKey {
		return q, ErrOtherServer
	}
	keys, ok := keysOf(q.Head().Keys)
	if !ok {
		return q, ErrUnknownKeys
	}
	return sign.Open[Q](keys, s)
}

// Asker says who has sent a question, before anybody has looked at its signature. ErrOtherServer: to another server than ours, or it is none.
func Asker(mainKey text.Fingerprint, s text.Signed) (keys text.Hash, err error) {
	read, ok := questions[text.LabelOf(s.Text)]
	if !ok {
		return keys, ErrOtherServer
	}
	h, err := read(s.Text)
	if err != nil || h.MainKey != mainKey {
		return keys, ErrOtherServer
	}
	return h.Keys, nil
}

var questions = map[string]func([]byte) (text.QuestionHead, error){
	text.Label(text.QuestionJoin{}):        headOf[text.QuestionJoin],
	text.Label(text.QuestionStatus{}):      headOf[text.QuestionStatus],
	text.Label(text.QuestionCertificate{}): headOf[text.QuestionCertificate],
	text.Label(text.QuestionTunnel{}):      headOf[text.QuestionTunnel],
	text.Label(text.QuestionVPN{}):         headOf[text.QuestionVPN],
	text.Label(text.QuestionUpdate{}):      headOf[text.QuestionUpdate],
	text.Label(text.QuestionGone{}):        headOf[text.QuestionGone],
}

func headOf[Q text.Question](b []byte) (text.QuestionHead, error) {
	q, err := text.Read[Q](b)
	return q.Head(), err
}

var ErrUnknownKeys = errors.New("papers: nobody known has these keys")

// OpenAppCertificate reads an app's question for a certificate. keys is its keys hash.
// Person and installation in it are only claims: they must be those of the sign-in.
func OpenAppCertificate(mainKey text.Fingerprint, s text.Signed) (q text.QuestionAppCertificate, keys text.Hash, err error) {
	return openApp(mainKey, s, func(q text.QuestionAppCertificate) (*text.Fingerprint, text.Pair) { return q.MainKey, q.Public })
}

// OpenAppTunnel reads an app's question for its place in the tunnel, in the same way.
func OpenAppTunnel(mainKey text.Fingerprint, s text.Signed) (q text.QuestionAppTunnel, keys text.Hash, err error) {
	return openApp(mainKey, s, func(q text.QuestionAppTunnel) (*text.Fingerprint, text.Pair) { return q.MainKey, q.Public })
}

func openApp[Q text.Labeled](mainKey text.Fingerprint, s text.Signed, of func(Q) (*text.Fingerprint, text.Pair)) (q Q, keys text.Hash, err error) {
	if q, err = text.Read[Q](s.Text); err != nil {
		return q, keys, err
	}
	knows, public := of(q)
	if knows == nil || *knows != mainKey {
		return q, keys, errors.New("papers: the app doesn't know this main key")
	}
	if q, err = sign.Open[Q](public, s); err != nil {
		return q, keys, err
	}
	keys, err = text.Sum(text.KeyApp{MainKey: mainKey, Keys: public})
	return q, keys, err
}

// OpenAnswer accepts only an answer of this server to exactly this question: signed by the
// settings key, for the asker's keys and the random value of the question. Another answer
// changes nothing, like none at all.
func OpenAnswer[A text.Answer](w Working, keys text.Hash, random text.Random, s text.Signed) (A, error) {
	a, err := sign.Open[A](w.List.Settings, s)
	if err != nil {
		return a, err
	}
	if h := a.Head(); h.MainKey != w.MainKey || h.Keys != keys || h.Random != random {
		return a, errors.New("papers: the answer belongs to another question")
	}
	return a, nil
}
