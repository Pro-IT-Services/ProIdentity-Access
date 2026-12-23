package managed

// LocalNetworkServer is one VPN server whose admin turned on "Disable VPN on
// local network", with the checks the app makes. See docs/local-network-api.md
// in the server repository.
type LocalNetworkServer struct {
	ServerID string `json:"server_id"`
	// PublicIP: nil when no public address is set (check skipped), else
	// whether this request came from one of them (decided by the server).
	PublicIP *bool    `json:"public_ip"`
	Subnets  []string `json:"subnets"`
	Probe    string   `json:"probe,omitempty"`
}

// LocalNetworkReply is the reply of GET /api/v1/local-network.
type LocalNetworkReply struct {
	Servers []LocalNetworkServer `json:"servers"`
}

// GetLocalNetwork returns the local-network checks of the user's servers that
// have them on. A server that predates the feature (404) counts as "no server
// has it on": an empty list, no error.
func (c *Client) GetLocalNetwork() (*LocalNetworkReply, error) {
	var resp LocalNetworkReply
	if err := c.getAuth("/local-network", &resp); err != nil {
		if isNotFound(err) {
			return &LocalNetworkReply{Servers: []LocalNetworkServer{}}, nil
		}
		return nil, err
	}
	if resp.Servers == nil {
		resp.Servers = []LocalNetworkServer{}
	}
	return &resp, nil
}
