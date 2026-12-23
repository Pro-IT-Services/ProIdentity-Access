package api

import (
	"net/http"

	"proidentity/internal/dashboard"
)

// GET /api/v1/dashboards: the dashboards assigned to the caller, directly or
// through a role, with the tiles of the resources and bundles they reach.
// An empty list means the apps show no dashboard.
func (s *Server) handleMyDashboards(w http.ResponseWriter, r *http.Request) {
	p, err := dashboard.Build(s.db, claimsFrom(r).UserID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, p)
}
