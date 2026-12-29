package papers

import "proidentity/remote/text"

// Updates is GET /v1/app/updates for those who may confirm, and GET /api/v1/remote/updates for full admins: which device has
// which version of the agent.
type Updates struct {
	// Release and Signatures are the agent that this server has. The app checks them itself (relsig.CheckAgent), and
	// remembers the newest one that it has ever seen: update.Late.
	Release    Bytes  `json:"release,omitempty"`
	Signatures Bytes  `json:"signatures,omitempty"`
	Version    string `json:"version,omitempty"` // the same in words, for the panel
	Trouble    string `json:"trouble,omitempty"` // why this server gives out no agent, in English
	State      string `json:"state,omitempty"`   // update.Testing, Wide or Stopped
	Stopped    string `json:"stopped,omitempty"` // why

	Groups  []UpdateGroup `json:"groups"`
	Devices []UpdateLine  `json:"devices"`
}

// Released is GET /api/v1/remote/agent/release, for everybody: with it an app checks an installer before it saves or starts it
// (relsig.CheckAgent, update.Copy).
type Released struct {
	Release    Bytes `json:"release"`
	Signatures Bytes `json:"signatures"`
}

// UpdateGroup is when the devices of a group change to a new version, by their own clock. From 0 to 0: at any time.
type UpdateGroup struct {
	Group text.ID `json:"group"`
	Name  string  `json:"name,omitempty"`
	Test  bool    `json:"test"` // gets new versions a day before the others
	From  int     `json:"from"` // hour, 0 to 23
	To    int     `json:"to"`
}

// UpdateLine is what the server knows of a device. What the device itself has signed stands in its list of sessions
// (text.RecordingSessions), and the app goes by that.
type UpdateLine struct {
	Device  text.ID        `json:"device"`
	Name    string         `json:"name"`
	Version string         `json:"version"`
	Trying  bool           `json:"trying,omitempty"`
	Since   int64          `json:"since"`
	Back    *text.WentBack `json:"back,omitempty"`
}

// SetUpdates is the body of POST /api/v1/remote/updates. What is missing stays as it is.
type SetUpdates struct {
	Groups []UpdateGroup `json:"groups,omitempty"`
	Now    bool          `json:"now,omitempty"`   // every device at its next moment without a session, without test group and hours
	GoOn   bool          `json:"go_on,omitempty"` // after Stopped: to all the same
}
