// Package testdata gives the public test keys to tests, also on a machine without the source. Only packages that make test releases use it, so
// no program that anybody gets contains them.
package testdata

import _ "embed"

//go:embed keys.json
var Keys []byte
