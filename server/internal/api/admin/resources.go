package admin

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/dashboard"
	"proidentity/internal/model"
	"proidentity/internal/ports"
)

type ResourceHandler struct{ DB *sqlx.DB }

// Networks with a shorter prefix, such as 0.0.0.0/1, open nearly everything the
// VPN server can route to, the server itself included.
const minDelegatedPrefix = 8

const wideNetworkDenied = "only a full admin can use networks larger than /8"

func isWideNetwork(kind string, mask *int) bool {
	return kind == "network" && mask != nil && *mask < minDelegatedPrefix
}

// ownBundle reports whether the caller has a bundle themselves: the given one,
// or any that contains the resource. Someone who may manage resources can't
// widen their own access; that takes a full admin, as for roles.
func ownBundle(db *sqlx.DB, r *http.Request, bundleID, resourceID string) bool {
	claims := claimsFrom(r)
	if claims == nil {
		return true
	}
	if claims.IsAdmin {
		return false
	}
	var n int
	err := db.Get(&n, `SELECT COUNT(*) FROM user_bundle_access uba
		WHERE uba.user_id=? AND (uba.bundle_id=? OR uba.bundle_id IN
			(SELECT rgm.resource_group_id FROM resource_group_members rgm WHERE rgm.resource_id=?))`,
		claims.UserID, bundleID, resourceID)
	return err != nil || n > 0
}

func isFullAdmin(r *http.Request) bool {
	claims := claimsFrom(r)
	return claims != nil && claims.IsAdmin
}

func (h *ResourceHandler) List(w http.ResponseWriter, r *http.Request) {
	resources := []model.Resource{}
	h.DB.Select(&resources, "SELECT * FROM resources ORDER BY name")
	jsonOK(w, resources)
}

func (h *ResourceHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string  `json:"name"`
		IPAddress   string  `json:"ip_address"`
		Type        string  `json:"type"`
		Mask        *int    `json:"mask"`
		Ports       *string `json:"ports"`
		Description *string `json:"description"`
	}
	if err := decode(r, &req); err != nil || req.Name == "" || req.IPAddress == "" {
		jsonError(w, 400, "name and ip_address required")
		return
	}
	name, err := cleanText("name", req.Name, 128)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Type == "" {
		req.Type = "host"
	}
	addr, mask, err := validateResourceAddress(req.Type, req.IPAddress, req.Mask)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	normalizedPorts, err := normalizeResourcePorts(req.Ports)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	if isWideNetwork(req.Type, mask) && !isFullAdmin(r) {
		jsonError(w, http.StatusForbidden, wideNetworkDenied)
		return
	}
	id := uuid.New().String()
	h.DB.Exec(
		"INSERT INTO resources (id, name, ip_address, type, mask, ports, description) VALUES (?, ?, ?, ?, ?, ?, ?)",
		id, name, addr, req.Type, mask, normalizedPorts, req.Description,
	)
	var res model.Resource
	h.DB.Get(&res, "SELECT * FROM resources WHERE id=?", id)
	jsonOK(w, res)
}

func (h *ResourceHandler) Get(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var res model.Resource
	if err := h.DB.Get(&res, "SELECT * FROM resources WHERE id=?", id); err != nil {
		jsonError(w, 404, "not found")
		return
	}
	jsonOK(w, res)
}

func (h *ResourceHandler) Update(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Name        *string `json:"name"`
		IPAddress   *string `json:"ip_address"`
		Type        *string `json:"type"`
		Mask        *int    `json:"mask"`
		Ports       *string `json:"ports"`
		Description *string `json:"description"`
	}
	decode(r, &req)
	var current model.Resource
	if err := h.DB.Get(&current, "SELECT * FROM resources WHERE id=?", id); err != nil {
		jsonError(w, http.StatusNotFound, "not found")
		return
	}
	// Everything is checked before anything is saved.
	next := current
	if req.Name != nil {
		name, err := cleanText("name", *req.Name, 128)
		if err != nil {
			jsonError(w, http.StatusBadRequest, err.Error())
			return
		}
		next.Name = name
	}
	if req.IPAddress != nil || req.Type != nil || req.Mask != nil {
		kind := current.Type
		ip := current.IPAddress
		mask := current.Mask
		if req.Type != nil {
			kind = *req.Type
		}
		if req.IPAddress != nil {
			ip = *req.IPAddress
		}
		if req.Mask != nil {
			mask = req.Mask
		}
		addr, normalizedMask, err := validateResourceAddress(kind, ip, mask)
		if err != nil {
			jsonError(w, http.StatusBadRequest, err.Error())
			return
		}
		next.IPAddress, next.Type, next.Mask = addr, kind, normalizedMask
	}
	if req.Ports != nil {
		normalizedPorts, err := normalizeResourcePorts(req.Ports)
		if err != nil {
			jsonError(w, http.StatusBadRequest, err.Error())
			return
		}
		next.Ports = normalizedPorts
	}
	if req.Description != nil {
		next.Description = req.Description
	}
	if !sameReach(current, next) && !isFullAdmin(r) {
		if isWideNetwork(next.Type, next.Mask) {
			jsonError(w, http.StatusForbidden, wideNetworkDenied)
			return
		}
		if ownBundle(h.DB, r, "", id) {
			jsonError(w, http.StatusForbidden, "this resource is in a bundle you have yourself, so only a full admin can change its address or ports")
			return
		}
	}
	if _, err := h.DB.Exec("UPDATE resources SET name=?, ip_address=?, type=?, mask=?, ports=?, description=? WHERE id=?",
		next.Name, next.IPAddress, next.Type, next.Mask, next.Ports, next.Description, id); err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var res model.Resource
	h.DB.Get(&res, "SELECT * FROM resources WHERE id=?", id)
	jsonOK(w, res)
}

// sameReach reports whether two versions of a resource open the same addresses
// and ports: the forms send all fields, also those that didn't change.
func sameReach(a, b model.Resource) bool {
	mask := func(r model.Resource) int {
		if r.Type != "network" || r.Mask == nil {
			return 32
		}
		return *r.Mask
	}
	portList := func(r model.Resource) string {
		if r.Ports == nil {
			return ""
		}
		return strings.TrimSpace(ports.Normalize(*r.Ports))
	}
	return a.IPAddress == b.IPAddress && a.Type == b.Type && mask(a) == mask(b) && portList(a) == portList(b)
}

func normalizeResourcePorts(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	normalized := ports.Normalize(*raw)
	if normalized == "" {
		return nil, nil
	}
	if err := ports.Validate(normalized); err != nil {
		return nil, err
	}
	return &normalized, nil
}

func (h *ResourceHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	h.DB.Exec("DELETE FROM resources WHERE id=?", id)
	DeleteDashboardItemsOf(h.DB, dashboard.OwnerResource, id)
	jsonOK(w, map[string]bool{"ok": true})
}

// Resource Groups

type ResourceGroupHandler struct{ DB *sqlx.DB }

func (h *ResourceGroupHandler) List(w http.ResponseWriter, r *http.Request) {
	rgs := []model.ResourceGroup{}
	h.DB.Select(&rgs, "SELECT * FROM resource_groups ORDER BY name")
	jsonOK(w, rgs)
}

func (h *ResourceGroupHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string  `json:"name"`
		Description *string `json:"description"`
	}
	if err := decode(r, &req); err != nil || req.Name == "" {
		jsonError(w, 400, "name required")
		return
	}
	id := uuid.New().String()
	h.DB.Exec("INSERT INTO resource_groups (id, name, description) VALUES (?, ?, ?)", id, req.Name, req.Description)
	var rg model.ResourceGroup
	h.DB.Get(&rg, "SELECT * FROM resource_groups WHERE id=?", id)
	jsonOK(w, rg)
}

func (h *ResourceGroupHandler) Get(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var rg model.ResourceGroup
	if err := h.DB.Get(&rg, "SELECT * FROM resource_groups WHERE id=?", id); err != nil {
		jsonError(w, 404, "not found")
		return
	}
	// Include members
	members := []model.Resource{}
	h.DB.Select(&members, `
		SELECT r.* FROM resources r
		JOIN resource_group_members rgm ON rgm.resource_id = r.id
		WHERE rgm.resource_group_id = ?`, id)
	jsonOK(w, map[string]any{"group": rg, "resources": members})
}

func (h *ResourceGroupHandler) Update(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
	}
	decode(r, &req)
	if req.Name != nil {
		h.DB.Exec("UPDATE resource_groups SET name=? WHERE id=?", *req.Name, id)
	}
	if req.Description != nil {
		h.DB.Exec("UPDATE resource_groups SET description=? WHERE id=?", *req.Description, id)
	}
	var rg model.ResourceGroup
	h.DB.Get(&rg, "SELECT * FROM resource_groups WHERE id=?", id)
	jsonOK(w, rg)
}

func (h *ResourceGroupHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	h.DB.Exec("DELETE FROM resource_groups WHERE id=?", id)
	DeleteDashboardItemsOf(h.DB, dashboard.OwnerBundle, id)
	// These two tables have no foreign key to resource_groups.
	h.DB.Exec("DELETE FROM user_bundle_access WHERE bundle_id=?", id)
	h.DB.Exec("DELETE FROM server_bundle_access WHERE bundle_id=?", id)
	jsonOK(w, map[string]bool{"ok": true})
}

func (h *ResourceGroupHandler) AddMember(w http.ResponseWriter, r *http.Request) {
	rgID := chi.URLParam(r, "id")
	var req struct {
		ResourceID string `json:"resource_id"`
	}
	decode(r, &req)
	if !isFullAdmin(r) {
		if ownBundle(h.DB, r, rgID, "") {
			jsonError(w, http.StatusForbidden, "you have this bundle yourself, so only a full admin can add resources to it")
			return
		}
		var res model.Resource
		if err := h.DB.Get(&res, "SELECT * FROM resources WHERE id=?", req.ResourceID); err != nil {
			jsonError(w, http.StatusNotFound, "not found")
			return
		}
		if isWideNetwork(res.Type, res.Mask) {
			jsonError(w, http.StatusForbidden, wideNetworkDenied)
			return
		}
	}
	h.DB.Exec("INSERT IGNORE INTO resource_group_members (resource_group_id, resource_id) VALUES (?, ?)",
		rgID, req.ResourceID)
	jsonOK(w, map[string]bool{"ok": true})
}

func (h *ResourceGroupHandler) RemoveMember(w http.ResponseWriter, r *http.Request) {
	rgID := chi.URLParam(r, "id")
	resID := chi.URLParam(r, "rid")
	h.DB.Exec("DELETE FROM resource_group_members WHERE resource_group_id=? AND resource_id=?", rgID, resID)
	jsonOK(w, map[string]bool{"ok": true})
}

// ListServers GET /admin/resource-groups/{id}/servers — servers this bundle is attached to.
func (h *ResourceGroupHandler) ListServers(w http.ResponseWriter, r *http.Request) {
	rgID := chi.URLParam(r, "id")
	type srv struct {
		ID     string `db:"id"     json:"id"`
		Name   string `db:"name"   json:"name"`
		Subnet string `db:"subnet" json:"subnet"`
	}
	var rows []srv
	if err := h.DB.Select(&rows, `
		SELECT s.id, s.name, s.subnet
		FROM wg_servers s
		JOIN server_bundle_access sba ON sba.server_id = s.id
		WHERE sba.bundle_id = ? AND s.is_active = 1
		ORDER BY s.name`, rgID); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, rows)
}

// AttachServer POST /admin/resource-groups/{id}/servers  body: {server_id}
func (h *ResourceGroupHandler) AttachServer(w http.ResponseWriter, r *http.Request) {
	rgID := chi.URLParam(r, "id")
	var req struct {
		ServerID string `json:"server_id"`
	}
	if err := decode(r, &req); err != nil || req.ServerID == "" {
		jsonError(w, 400, "server_id required")
		return
	}
	if _, err := h.DB.Exec(
		"INSERT IGNORE INTO server_bundle_access (server_id, bundle_id) VALUES (?, ?)",
		req.ServerID, rgID,
	); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// DetachServer DELETE /admin/resource-groups/{id}/servers/{sid}
func (h *ResourceGroupHandler) DetachServer(w http.ResponseWriter, r *http.Request) {
	rgID := chi.URLParam(r, "id")
	sID := chi.URLParam(r, "sid")
	h.DB.Exec("DELETE FROM server_bundle_access WHERE server_id=? AND bundle_id=?", sID, rgID)
	// A bundle no longer allowed on the server can't stay assigned on it.
	h.DB.Exec("DELETE FROM user_bundle_access WHERE server_id=? AND bundle_id=?", sID, rgID)
	jsonOK(w, map[string]bool{"ok": true})
}
