package sign_test

import (
	"crypto/elliptic"
	"testing"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

func TestSeeds(t *testing.T) {
	s := sign.NewSeeds()
	if s == sign.NewSeeds() {
		t.Fatal("twice the same")
	}
	one, two := vectors.Must(s.Key()), vectors.Must(s.Key())
	if vectors.Must(one.Public()) != vectors.Must(two.Public()) {
		t.Fatal("two keys from the same seeds")
	}
	if _, err := sign.Open[text.SettingsStateNumber](vectors.Must(two.Public()), must(one.Sign(state))); err != nil {
		t.Error(err)
	}
	// Each half comes from its own part.
	for _, i := range []int{0, 63} {
		c := s
		c[i] ^= 1
		k := vectors.Must(vectors.Must(c.Key()).Public())
		old := vectors.Must(one.Public())
		if (k.PQ != old.PQ) != (i < 32) || (k.Classic != old.Classic) != (i >= 32) {
			t.Errorf("byte %d changes the wrong half", i)
		}
	}
	var none, large sign.Seeds
	elliptic.P256().Params().N.FillBytes(large[32:])
	for name, bad := range map[string]sign.Seeds{"zero": none, "too large": large} {
		if _, err := bad.Key(); err == nil {
			t.Errorf("accepted: a P-256 number that is %s", name)
		}
	}
}
