package platform

import (
	"os"
	"regexp"
	"testing"
)

// launchd writes the service's log as root and follows links on the way there. The
// folder must be the program's own; /Library/Logs may be open to admin users. (Read
// from the source, so that it's checked on every platform.)
func TestLaunchdLogIsInTheProgramFolder(t *testing.T) {
	src, err := os.ReadFile("service_darwin.go")
	if err != nil {
		t.Fatal(err)
	}
	paths := regexp.MustCompile(`<key>Standard(?:Error|Out)Path</key>\s*<string>([^<]*)</string>`).FindAllSubmatch(src, -1)
	if len(paths) != 2 {
		t.Fatalf("found %d log paths", len(paths))
	}
	for _, p := range paths {
		if string(p[1]) != "/Library/ProIdentity/daemon.log" {
			t.Errorf("launchd logs to %s", p[1])
		}
	}
}
