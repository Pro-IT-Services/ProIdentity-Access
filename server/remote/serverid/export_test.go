package serverid

import "testing"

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
