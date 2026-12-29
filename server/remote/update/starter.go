package update

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The starter is the program as it was installed, started with WordStarter by the service of the system. It runs one version
// (State.Start), listens to its lines, and changes nothing by itself. It has no network, no keys and no settings.

// Words behind the name of the program.
const (
	WordStarter = "starter"  // the service of the system
	WordSetup   = "setup"    // setup WORD, or setup ADDRESS CODE: what the installer runs once, as root or SYSTEM (papers.Word). It asks nobody and needs no server yet
	WordTake    = "take"     // take FOLDER: checks what the agent has loaded, once more and in its own copy. Root or SYSTEM, without a network
	WordRemove  = "remove"   // takes everything away
	WordGone    = "gone"     // tells the server that it is taken away here, with the rights of the agent. Only remove runs it
	WordVersion = "version"  // prints Version and nothing else
	WordLicence = "licences" // prints the licences of what is built into it
	WordRepair  = "repair"   // behind the word for the agent: Run.OnlyRepair

	// Only on a scanner, and only as the user of a box (package scan/box).
	WordBox   = "box"       // looks into files of strangers
	WordEmpty = "box-empty" // ends everything of this user, and deletes what lies in its folder

	WordEset      = "eset"       // the helper of a scanner that asks ESET, a service of its own
	WordEsetCheck = "eset-check" // whether there is an ESET here that can do that. The script of the installer asks
)

// Lines that the version says, on its standard output. On Windows its service passes on those of the agent. Whoever has taken
// over the agent can say all of them: with that he can end it, or keep it from going back. Nothing else.
const (
	SayAlive     = "alive"     // every AliveEvery
	SayWorks     = "works"     // the same, and the server has said within the last minute that everything works there (text.AnswerStatus)
	SayConnected = "connected" // now, for the first time since this start
	SayTake      = "take"      // a release lies in its folder "update". Answer: HearTaken or HearRefused
	SaySwitch    = "switch"    // switch VERSION: change to it now. No session is open any more, and none begins
	SayRemoved   = "removed"   // two people, or one, have taken this device out, with a signed step: take the agent away
)

// Lines that it hears, on its standard input. When that is closed, it ends.
const (
	HearTaken   = "taken"   // taken VERSION
	HearRefused = "refused" // refused WHY, for the log
	HearDamaged = "damaged" // damaged VERSION: load it again (Run.Damaged)
	HearSession = "session" // only on Windows: somebody has signed in or out there, or locked the screen
)

const (
	AliveEvery = 10 * time.Second
	HangsAfter = time.Minute // without a line. Time in which the computer sleeps doesn't count
	MostLine   = 200         // bytes. Whoever reads one stops there
)

var switchRe = regexp.MustCompile(`^` + SaySwitch + ` ((?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2})$`)

// Said reads a line of the version. Everything else is an error, and ends it.
func Said(line string) (word, version string, err error) {
	switch line {
	case SayAlive, SayWorks, SayConnected, SayTake, SayRemoved:
		return line, "", nil
	}
	if m := switchRe.FindStringSubmatch(line); m != nil {
		return SaySwitch, m[1], nil
	}
	return "", "", fmt.Errorf("update: the agent says something wrong: %.40q", strings.ToValidUTF8(line, "?"))
}

// MostRefused is how many orders of the agent may be refused within a minute. An agent that was taken over could send them without end, and each
// one costs lines in a log. So it is ended then, and started anew.
const MostRefused = 10

// Refused counts them.
type Refused struct {
	mu    sync.Mutex
	since time.Time
	n     int
}

// Another says how many there were within this minute, with this one.
func (r *Refused) Another() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := time.Now(); now.Sub(r.since) > time.Minute {
		r.since, r.n = now, 0
	}
	r.n++
	return r.n
}

// TooMany: this agent is wrong.
func (r *Refused) TooMany() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n >= MostRefused && time.Since(r.since) <= time.Minute
}

// Pause is how long the starter waits before it starts a version again that has ended n times in a row, or has run for
// less than ten minutes each time.
func Pause(n int) time.Duration {
	list := []time.Duration{time.Second, 5 * time.Second, 30 * time.Second, time.Minute}
	return list[min(max(n, 1), len(list))-1]
}
