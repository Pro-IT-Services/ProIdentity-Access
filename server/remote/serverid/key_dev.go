//go:build relsigdev

package serverid

import _ "embed"

// The same file for dev builds, from a page of software: `permitweb-test dev-key` in scripts/permitweb. It lies only on the computer that builds
// them, so without this file such a build stops. No release has this tag.
//
//go:embed dev-permit-key.json
var permitKey []byte
