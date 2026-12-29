//go:build !relsigdev

package serverid

import _ "embed"

// The public half of a key only for permits, as `permit new-key` writes it. "null": there is
// none, and only the release key signs permits. This is the place for one later.
//
//go:embed permit-key.json
var permitKey []byte
