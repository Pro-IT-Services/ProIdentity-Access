//go:build softkey

package remote

import (
	"os"
	"path/filepath"

	"proidentity/remote/securitykey"
	"proidentity/remote/securitykey/softkey"
)

// openKey: test builds never touch a real key. Theirs is made of software and says yes by itself.
// It lies in the file PI_SOFTKEY, or beside the app's other files. Another file in its place is
// another key.
func openKey(s *Service) securitykey.Token {
	path := os.Getenv("PI_SOFTKEY")
	if path == "" {
		path = filepath.Join(s.host.Folder, "software-key.json")
	}
	return softkey.File(path)
}
