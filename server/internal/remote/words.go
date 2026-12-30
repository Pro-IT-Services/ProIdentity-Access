//go:build linux

package remote

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// What a change does, in English for the log, the alerts and the panel. The app makes its own words of the same
// facts (access.Fact). There is never a code in them: nobody shall compare one that comes from this server.

// known finds what this server knows about a device that stands in a list.
func known(mainKey text.Fingerprint, entries ...map[string]papers.Bytes) func(text.AccessDeviceHash) (access.Entry, bool) {
	return func(h text.AccessDeviceHash) (access.Entry, bool) {
		for _, m := range entries {
			if e, err := access.EntryOf(mainKey, h, m[name(h.Keys)]); err == nil {
				return e, true
			}
		}
		return access.Entry{}, false
	}
}

// between says what is different in two lists. before is empty for the very first one.
func between(before, now access.List, entries ...map[string]papers.Bytes) (string, error) {
	if before.Settings == nil {
		before.Settings = &text.AccessSettings{}
	}
	facts, err := access.Between(before, now, known(now.MainKey, entries...))
	var words []string
	for _, x := range facts {
		if w := factWords(x); !slices.Contains(words, w) {
			words = append(words, w)
		}
	}
	return strings.Join(words, "; "), err
}

var rightWords = map[string]string{text.SessionTerminal: "terminal", text.SessionScreen: "screen", text.SessionScreenView: "screen (only sees)",
	text.SessionWeb: "web pages", text.SessionDesktop: "Remote Desktop and VNC", text.SessionVNC: "VNC", text.SessionWatch: "live view of others",
	text.RightDirect: "screen without asking", text.AbilityCopyTo: "files to the device", text.AbilityCopyFrom: "files from the device"}

func rightNames(kinds []string) string {
	var list []string
	for _, k := range kinds {
		w := rightWords[k]
		if w == "" {
			w = fmt.Sprintf("%q", k)
		}
		list = append(list, w)
	}
	return strings.Join(list, ", ")
}

func factWords(x access.Fact) string {
	who, device := fmt.Sprintf("%q", x.Who), "a device"
	if x.Role {
		who = "the role " + who
	}
	if x.Name != "" {
		device = fmt.Sprintf("%q", x.Name)
	}
	// more is for what comes, less for what goes.
	say := func(more, less string, args ...any) string {
		if x.More {
			return fmt.Sprintf(more, args...)
		}
		return fmt.Sprintf(less, args...)
	}
	switch x.What {
	case access.FactPerson:
		return say("%s is a new person", "%s is taken out", who)
	case access.FactName:
		return fmt.Sprintf("%q has another name: %s", x.Was, who)
	case access.FactManages:
		return say("%s may confirm changes", "%s may not confirm changes any more", who)
	case access.FactRecordings:
		return say("%s sees recordings", "%s doesn't see recordings any more", who)
	case access.FactAlone:
		return say("%s opens critical devices without others", "%s doesn't open critical devices without others any more", who)
	case access.FactKey:
		return say("%s has a new security key", "a security key of %s is gone", who)
	case access.FactComputer:
		return say("%s confirms with the code from the phone on the computer %q", "%s doesn't confirm on the computer %q any more", who, x.Name)
	case access.FactOwnKey:
		return fmt.Sprintf("%s has a new own key for recordings", who)
	case access.FactPhone:
		return say("%s has a new phone", "a phone of %s is gone", who)
	case access.FactRole:
		if x.Was != "" {
			return fmt.Sprintf("the role %q has another name: %q", x.Was, x.Who)
		}
		return say("%s is new", "%s is gone", who)
	case access.FactMember:
		return say("%s is in the role %q", "%s isn't in the role %q any more", who, x.Name)
	case access.FactGroup:
		if x.Was != "" {
			return fmt.Sprintf("the group %q has another name: %q", x.Was, x.Name)
		}
		return say("the group %q is new", "the group %q is gone", x.Name)
	case access.FactUnscanned:
		return say("in the group %q files may also be copied if nobody could check them, also with critical devices", "in the group %q only checked files may be copied from now on, and with critical devices none without a scanner", x.Name)
	case access.FactScanner:
		return say("the device %s checks all copied files, and does nothing else", "the device %s doesn't check files any more", device)
	case access.FactChecked:
		return say("copied files have to be checked by a scanner", "copied files aren't checked any more")
	case access.FactRight:
		return say("%s may in the group %q: %s", "%s may not any more in the group %q: %s", who, x.Group, rightNames(x.Kinds))
	case access.FactLimited:
		if x.More {
			return fmt.Sprintf("%s may on %s until %s: %s", who, device, time.Unix(int64(x.Until), 0).UTC().Format("2006-01-02 15:04 UTC"), rightNames(x.Kinds))
		}
		return fmt.Sprintf("the access of %s to %s for a limited time is over", who, device)
	case access.FactRule:
		if !x.More {
			return fmt.Sprintf("the rule for %s on %s is gone: %s", who, device, rightNames(x.Kinds))
		}
		asks := "without approval"
		if x.Ask {
			var yes []string
			for _, y := range x.Yes {
				if yes = append(yes, fmt.Sprintf("%q", y.Who)); y.Role {
					yes[len(yes)-1] = fmt.Sprintf("the role %q", y.Who)
				}
			}
			asks = "each connection needs the yes of " + strings.Join(yes, " or ")
		}
		return fmt.Sprintf("%s may on %s: %s, %s", who, device, rightNames(x.Kinds), asks)
	case access.FactDevice:
		if !x.More {
			return fmt.Sprintf("the device %s is gone", device)
		}
		w := fmt.Sprintf("the device %s in the group %q", device, x.Group)
		if x.Address != "" {
			w += fmt.Sprintf(" at %s (%s), reached through %q", x.Address, strings.Join(x.Opens, ", "), x.Through)
		}
		if x.Was != "" {
			return w + ", before: " + fmt.Sprintf("%q in the group %q", x.Was, x.WasGroup)
		}
		if x.NotCompared {
			return w + " is new, and nobody has compared its code"
		}
		if x.Proven {
			return w + " is new. It came with an installer of the app that has proposed it, so nobody had to compare its code"
		}
		return w + " is new"
	case access.FactCompared:
		return say("somebody has compared the code of the device %q", "that somebody has compared the code of the device %q doesn't count any more", x.Name)
	case access.FactOneAdmin:
		return say("one admin is enough for every change from now on", "whatever gives something needs two people from now on")
	case access.FactAddress:
		if x.Name == "" {
			return "the devices ask where their installer says"
		}
		return "the devices ask at " + x.Name + " from now on"
	case access.FactCritical:
		switch {
		case x.Others == 0:
			return device + " isn't critical any more"
		case x.WasOthers == 0:
			return fmt.Sprintf("%s is critical, others who have to agree: %d", device, x.Others)
		}
		return fmt.Sprintf("%s is critical, others who have to agree: %d instead of %d", device, x.Others, x.WasOthers)
	case access.FactPhones:
		return say("phones count", "phones don't count any more")
	case access.FactCodes:
		return say("people may confirm with the code from the phone, without a security key", "codes from the phone don't count any more, only security keys")
	case access.FactQuiet:
		return say("nobody is told any more that somebody watches live", "whoever is watched live is told again")
	case access.FactRecordingsKey:
		return "there is a new key for recordings"
	case access.FactRecoveryKey:
		return "another recovery file opens recordings"
	}
	return x.What
}

// shown refuses a change by a security key that nobody could have seen completely. What the main key has signed
// counts anyway: it is the way out of everything.
func shown(words, signer string, err error) (string, error) {
	switch {
	case errors.Is(err, access.ErrNotShown) && signer != "":
		return "", invalid("%v", err)
	case err != nil:
		return strings.TrimPrefix(words+"; something that this server can't name", "; "), nil
	case words == "":
		return "nothing", nil
	}
	return words, nil
}

// several is "1 day" or "7 days".
func several(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
