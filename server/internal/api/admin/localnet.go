package admin

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"proidentity/internal/localnet"
	"proidentity/internal/requestip"
)

// GET /admin/servers/{id}/local-network: the server's "Disable VPN on local
// network" setting, and the admin's own address as this server sees it (to
// fill in the office's public address from the office).
func (h *ServerHandler) GetLocalNetwork(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !h.serverExists(id) {
		jsonError(w, http.StatusNotFound, "not found")
		return
	}
	c, err := localnet.Get(h.DB, id)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "could not load the setting")
		return
	}
	jsonOK(w, map[string]any{"config": c, "your_ip": requestip.ClientIP(r)})
}

// PUT /admin/servers/{id}/local-network
func (h *ServerHandler) SetLocalNetwork(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !h.serverExists(id) {
		jsonError(w, http.StatusNotFound, "not found")
		return
	}
	var c localnet.Config
	if err := decode(r, &c); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := c.Validate(); err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := localnet.Save(h.DB, id, c); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not save the setting")
		return
	}
	jsonOK(w, map[string]any{"config": c})
}

func (h *ServerHandler) serverExists(id string) bool {
	var n int
	_ = h.DB.Get(&n, "SELECT COUNT(*) FROM wg_servers WHERE id=?", id)
	return n > 0
}
