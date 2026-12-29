package recording

import (
	"slices"
	"time"

	"proidentity/remote/text"
)

func keyHash(l text.RecordingViewers) (text.Hash, error) {
	return text.Sum(text.KeyRecordings{MainKey: l.MainKey, HPKE: l.Key})
}

// Keep is how long the server keeps a recording, and a device the line about its session.
const Keep = 90 * 24 * time.Hour

// Missing are the sessions that the device has signed but the server has no recording of. Those
// that are old enough to be deleted don't count.
func Missing(s text.RecordingSessions, have []text.ID) (list []text.RecordedSession) {
	oldest := time.Now().Add(time.Hour - Keep).Unix()
	for _, x := range s.Sessions {
		if int64(x.Began) > oldest && !slices.Contains(have, x.Session) {
			list = append(list, x)
		}
	}
	return list
}
