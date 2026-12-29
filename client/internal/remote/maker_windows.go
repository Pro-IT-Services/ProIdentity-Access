package remote

import (
	"os"

	"wg-client/internal/authenticode"
)

func signedBy(f *os.File) (string, error) {
	company, invalid, err := authenticode.Signer(f)
	if invalid != nil {
		return "", invalid
	}
	return company, err
}
