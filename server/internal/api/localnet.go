package api

import (
	"net/http"

	"proidentity/internal/localnet"
	"proidentity/internal/requestip"
)

// GET /api/v1/local-network: for the person's VPN servers that have "Disable
// VPN on local network" on, whether they're on that server's network as far
// as the server can tell (public address), and the checks the app makes
// itself (subnets, an address to reach). See docs/local-network-api.md.
func (s *Server) handleLocalNetwork(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	servers, err := s.registry.UserServers(claims.UserID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "could not load the servers")
		return
	}
	ids := make([]string, 0, len(servers))
	for _, sv := range servers {
		if sv.IsActive {
			ids = append(ids, sv.ID)
		}
	}
	checks, err := localnet.ForServers(s.db, ids, requestip.ClientIP(r))
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "could not load the setting")
		return
	}
	jsonOK(w, map[string]any{"servers": checks})
}
