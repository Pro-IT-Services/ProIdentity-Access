//go:build !relsigdev

package serverid

import _ "embed"

// What the owner's page for permits gives for the next version (FromPage), as it is. "null": there is no such page yet, and only the release key
// signs permits.
//
//go:embed permit-key.json
var permitKey []byte
