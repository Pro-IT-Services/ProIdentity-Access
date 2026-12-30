//go:build remote

package main

// Every release from 0.8.0 on is built with the tag remote (tools/remotecheck). Without it nothing of internal/remote and of the
// module in the folder remote gets into the server: no other file imports them.
import (
	"fmt"
	"os"

	"github.com/jmoiron/sqlx"

	"proidentity/internal/api"
	"proidentity/internal/remote"
	"proidentity/internal/remote/fence"
	"proidentity/internal/remotehook"
	"proidentity/internal/storagekey"
	"proidentity/remote/relay"
	"proidentity/remote/tunnel/program"
)

// remoteCommand runs the words that a normal build takes for the name of a settings file.
func remoteCommand(args []string) (code int, known bool) {
	if len(args) == 0 {
		return 0, false
	}
	run := map[string]func(string) error{"relay": relay.Run, "tunnel": program.Run, "guard": fence.Guard}[args[0]]
	switch {
	case args[0] == "remote":
		return remote.Command(args[1:], os.Stdout, os.Stderr), true
	case run == nil:
		return 0, false
	case len(args) == 2 && args[1] == "--supported": // the condition in the units
		return 0, true
	case len(args) != 2:
		fmt.Fprintf(os.Stderr, "usage: proidentity %s <run folder>\n", args[0])
		return 2, true
	}
	if err := run(args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", args[0], err)
		return 1, true
	}
	return 0, true
}

func remoteHook(settings, certificate string, db *sqlx.DB, key *storagekey.Key) remotehook.Hook {
	c := remote.New(settings, db, key)
	c.Certificate = certificate
	return c
}

func remoteCodes(s *api.Server) remotehook.Codes { return s.RemoteCodes() }
