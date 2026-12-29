//go:build linux

package remote

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// maxCopies is how many copies a device may name in a minute. An honest app has one at a time in
// each session.
const maxCopies = 120

// copying is a device's question before each copy. It gets a yes only if the session runs and was
// approved with this ability, and never without a line in the log. Which files they are stands only on
// the device and in the recording: this server never hears a name.
func (c *Control) copying(w http.ResponseWriter, r *http.Request, d *device) {
	var f papers.Copying
	if !body(w, r, &f) {
		return
	}
	need, where := text.AbilityCopyFrom, "from the device"
	if f.To {
		need, where = text.AbilityCopyTo, "to the device"
	}
	c.mu.Lock()
	s := c.sessions[f.Session]
	may := s != nil && s.device == d && s.granted && slices.Contains(s.ticket.Abilities, need) && s.still(c, s.person) == nil
	c.mu.Unlock()
	switch {
	case !may:
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, errors.New("this session may not copy files "+where))
		return
	case !c.limits.ok("files "+d.ID.String(), maxCopies, time.Minute):
		refuse(w, http.StatusTooManyRequests, papers.CodeLimit, errors.New("too many copies"))
		return
	}
	e := s.line(filesCopied, f.Session)
	e.Detail = fmt.Sprintf("files and folders: %d, %s, %s", f.Files, sizeWords(f.Bytes), where)
	if err := c.record(e); err != nil {
		refuseWith(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func sizeWords(bytes uint64) string {
	if bytes < 1000 {
		return fmt.Sprintf("%d bytes", bytes)
	}
	v, unit := float64(bytes), 0
	for ; v >= 1000 && unit < 4; unit++ {
		v /= 1000
	}
	return fmt.Sprintf("%.1f %s", v, []string{"", "KB", "MB", "GB", "TB"}[unit])
}
