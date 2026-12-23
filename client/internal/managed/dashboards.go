package managed

import (
	"errors"
	"net/http"
)

// Dashboards is the reply of GET /api/v1/dashboards: the dashboards an admin
// assigned to the user, plus the tiles of the resources and bundles they reach.
// An empty list means the app shows no dashboard at all.
type Dashboards struct {
	Dashboards []Dashboard       `json:"dashboards"`
	Images     map[string]string `json:"images"`  // image id -> data URL
	Servers    map[string]string `json:"servers"` // server id -> name, for "connect first"
	Version    string            `json:"version"` // changes whenever anything above does
}

// Dashboard is one dashboard: its own items, then sections of the bundles and
// resources the user reaches.
type Dashboard struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Description string             `json:"description,omitempty"`
	Items       []DashboardItem    `json:"items"`
	Sections    []DashboardSection `json:"sections"`
}

// DashboardSection groups the tiles of one bundle or resource.
type DashboardSection struct {
	Type  string          `json:"type"` // bundle or resource
	ID    string          `json:"id"`
	Name  string          `json:"name"`
	Items []DashboardItem `json:"items"`
}

// DashboardItem is a tile (link, launch), a heading or a note (text).
type DashboardItem struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
	Icon        string   `json:"icon,omitempty"`
	ImageID     string   `json:"image_id,omitempty"`
	Color       string   `json:"color,omitempty"`
	NeedsVPN    bool     `json:"needs_vpn"`
	ServerIDs   []string `json:"server_ids,omitempty"`
}

// FindItem returns the item with the given id from any dashboard or section.
func (d *Dashboards) FindItem(id string) (DashboardItem, bool) {
	if d == nil || id == "" {
		return DashboardItem{}, false
	}
	for _, db := range d.Dashboards {
		for _, it := range db.Items {
			if it.ID == id {
				return it, true
			}
		}
		for _, sec := range db.Sections {
			for _, it := range sec.Items {
				if it.ID == id {
					return it, true
				}
			}
		}
	}
	return DashboardItem{}, false
}

// GetDashboards returns the user's dashboards. A server that predates
// dashboards (404) counts as "no dashboards": an empty list, no error.
func (c *Client) GetDashboards() (*Dashboards, error) {
	var resp Dashboards
	if err := c.getAuth("/dashboards", &resp); err != nil {
		if isNotFound(err) {
			return &Dashboards{Dashboards: []Dashboard{}}, nil
		}
		return nil, err
	}
	if resp.Dashboards == nil {
		resp.Dashboards = []Dashboard{}
	}
	return &resp, nil
}

// isNotFound: the route doesn't exist. Our server answers JSON; an older one's
// router may answer plain text, which comes back as UnavailableError.
func isNotFound(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
		return true
	}
	var u *UnavailableError
	return errors.As(err, &u) && u.Status == http.StatusNotFound
}
