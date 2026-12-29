//go:build relsigdev

package serverid

import _ "embed"

// The public half of a permit key for dev builds, made with `permit new-key`. It lies only on
// the computer that builds them, so without this file such a build stops. No release has this
// tag.
//
//go:embed dev-permit-key.json
var permitKey []byte
