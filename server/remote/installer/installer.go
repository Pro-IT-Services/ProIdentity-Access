// Package installer has what puts the agent on a device. The script for Linux and the Mac, and the MSI for Windows, are files of a
// release (relsig.AgentSystems, build.ps1). The script for PowerShell comes from the server.
package installer

import (
	_ "embed"
	"fmt"
	"strings"

	"proidentity/remote/update"
)

//go:embed windows/install.ps1
var windows string

// Windows is the script for PowerShell. The line from papers.JoinLineWindows runs it. It loads the MSI and checks our
// signature before anything of it runs.
func Windows() string { return strings.ReplaceAll(windows, "@COMPANY@", update.Company) }

//go:embed unix/install.sh
var script string

//go:embed unix/proidentity-agent.service
var linux string

//go:embed unix/proidentity-scanner.service
var scanner string

// EsetUnit is the service of the helper that asks ESET (package scan/eset). cmd/esettest tries ESET with the same limits.
//
//go:embed unix/proidentity-eset.service
var EsetUnit string

//go:embed unix/com.proitservices.proidentity.agent.plist
var mac string

// UnixSystems are those that the script is for.
var UnixSystems = []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64"}

// Unix is the script for Linux and the Mac, with what both systems read about the service, and the SHA-256 of the program for
// each system in it. It takes no other program.
func Unix(sums map[string]string) (string, error) {
	with := []string{"@LINUX@\n", strings.TrimSpace(linux) + "\n", "@SCANNER@\n", strings.TrimSpace(scanner) + "\n", "@ESET@\n", strings.TrimSpace(EsetUnit) + "\n", "@MAC@\n", strings.TrimSpace(mac) + "\n"}
	for _, s := range UnixSystems {
		if len(sums[s]) != 64 || strings.Trim(sums[s], "0123456789abcdef") != "" {
			return "", fmt.Errorf("installer: the checksum for %s is missing", s)
		}
		with = append(with, "@"+s+"@", sums[s])
	}
	return strings.NewReplacer(with...).Replace(script), nil
}
