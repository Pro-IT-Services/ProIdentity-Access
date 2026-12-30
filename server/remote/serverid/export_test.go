package serverid

import "testing"

func CheckPageKey(k PageKey) error { return k.check() }

func SetWithdrawn(t testing.TB, file string) {
	before := withdrawnFile
	withdrawnFile = []byte(file)
	t.Cleanup(func() { withdrawnFile = before })
}

func SetEarlier(t testing.TB, file string) {
	before := earlierFile
	earlierFile = []byte(file)
	t.Cleanup(func() { earlierFile = before })
}

func SetFromPage(t testing.TB, file string) {
	before := permitKey
	permitKey = []byte(file)
	t.Cleanup(func() { permitKey = before })
}
