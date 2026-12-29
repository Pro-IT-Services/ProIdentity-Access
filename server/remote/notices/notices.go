// Package notices has the licences of everything that is built into the agent and its Remote Desktop part. client/tools/notices writes the
// file. "agent licences" prints it, and the installer for Windows puts it beside the program.
package notices

import _ "embed"

//go:embed THIRD-PARTY-NOTICES.txt
var Text string
