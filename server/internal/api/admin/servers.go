package admin

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/model"
	"proidentity/internal/wireguard"
)

// ServerHandler handles WireGuard server CRUD and assignment operations.
type ServerHandler struct {
	Registry *wireguard.Registry
	DB       *sqlx.DB
}

type endpointRequest struct {
	Name     string `json:"name"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Priority int    `json:"priority"`
	Enabled  *bool  `json:"enabled"`
}

// List GET /admin/servers
// Returns each DB row decorated with `running: bool` so the admin panel can
// distinguish servers that are actually live from ones whose interface failed
// to come up at boot or were marked inactive.
func (h *ServerHandler) List(w http.ResponseWriter, r *http.Request) {
	servers, err := h.Registry.AllFromDB()
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	runningIDs := map[string]bool{}
	for _, inst := range h.Registry.All() {
		runningIDs[inst.Server.ID] = true
	}
	out := make([]map[string]any, 0, len(servers))
	for _, s := range servers {
		out = append(out, h.safeServerResponse(s, runningIDs[s.ID]))
	}
	jsonOK(w, out)
}

// Create POST /admin/servers
func (h *ServerHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string            `json:"name"`
		Endpoint  string            `json:"endpoint"`
		Port      int               `json:"port"`
		Iface     string            `json:"interface_name"`
		Subnet    string            `json:"subnet"`
		DNS       string            `json:"dns"`
		External  bool              `json:"external"`
		PublicKey string            `json:"public_key"` // only for external
		Endpoints []endpointRequest `json:"endpoints"`
	}
	if err := decode(r, &req); err != nil {
		jsonError(w, 400, "invalid request")
		return
	}
	// It takes over an interface this server didn't make, and its peers.
	if req.External && !isFullAdmin(r) {
		jsonError(w, http.StatusForbidden, "only a full admin can add an existing WireGuard interface")
		return
	}
	if req.Name == "" || req.Endpoint == "" || req.Iface == "" || req.Subnet == "" {
		jsonError(w, 400, "name, endpoint, interface_name, and subnet are required")
		return
	}
	if req.Port == 0 {
		req.Port = 51820
	}
	name, err := cleanText("name", req.Name, 128)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	endpoint, err := validateHost("endpoint", req.Endpoint)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	port, err := validatePort("port", req.Port)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	iface, err := validateInterfaceName(req.Iface)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	subnet, err := validateIPv4Prefix("subnet", req.Subnet, 8, 30)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	dns, err := validateDNSList(req.DNS)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	endpoints, err := validatedEndpoints(req.Endpoints, endpoint, port)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.checkNoClash(iface, subnet); err != nil {
		jsonError(w, http.StatusConflict, err.Error())
		return
	}

	if req.External {
		publicKey, err := validateWireGuardPublicKey(req.PublicKey)
		if err != nil {
			jsonError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := wireguard.CheckUnusedInterface(iface); err != nil {
			jsonError(w, http.StatusConflict, err.Error())
			return
		}
		srv, err := h.Registry.CreateExternal(name, endpoint, port, iface, publicKey, subnet, dns)
		if err != nil {
			jsonError(w, 500, err.Error())
			return
		}
		if err := h.replaceServerEndpoints(srv.ID, endpoints); err != nil {
			jsonError(w, 500, err.Error())
			return
		}
		jsonOK(w, h.safeServerResponse(*srv, true))
		return
	}

	srv, err := h.Registry.Create(name, endpoint, port, iface, subnet, dns)
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	if err := h.replaceServerEndpoints(srv.ID, endpoints); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, h.safeServerResponse(*srv, true))
}

// checkNoClash refuses a server whose interface or subnet is already used by
// another one. Two servers sharing an address range would hand the same client
// address to different people, and firewall rules keyed by that address would
// then apply to both.
func (h *ServerHandler) checkNoClash(iface, subnet string) error {
	servers, err := h.Registry.AllFromDB()
	if err != nil {
		return err
	}
	want, err := netip.ParsePrefix(subnet)
	if err != nil {
		return err
	}
	for _, s := range servers {
		if s.InterfaceName == iface {
			return fmt.Errorf("interface %s is already used by server %q", iface, s.Name)
		}
		if p, err := netip.ParsePrefix(s.Subnet); err == nil && p.Overlaps(want) {
			return fmt.Errorf("subnet %s overlaps %s of server %q", subnet, s.Subnet, s.Name)
		}
	}
	return nil
}

// Get GET /admin/servers/{id}
func (h *ServerHandler) Get(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	servers, err := h.Registry.AllFromDB()
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	for _, s := range servers {
		if s.ID == id {
			_, running := h.Registry.Get(s.ID)
			jsonOK(w, h.safeServerResponse(s, running == nil))
			return
		}
	}
	jsonError(w, 404, "server not found")
}

func (h *ServerHandler) safeServerResponse(s model.WGServer, running bool) map[string]any {
	endpoints, _ := h.listServerEndpoints(s.ID)
	return map[string]any{
		"id":             s.ID,
		"name":           s.Name,
		"endpoint":       s.Endpoint,
		"port":           s.Port,
		"interface_name": s.InterfaceName,
		"subnet":         s.Subnet,
		"dns":            s.DNS,
		"external":       s.External,
		"is_active":      s.IsActive,
		"created_at":     s.CreatedAt,
		"running":        running,
		"endpoints":      endpoints,
	}
}

// Update PUT /admin/servers/{id}
func (h *ServerHandler) Update(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Name      string            `json:"name"`
		Endpoint  string            `json:"endpoint"`
		Port      int               `json:"port"`
		DNS       string            `json:"dns"`
		Endpoints []endpointRequest `json:"endpoints"`
	}
	if err := decode(r, &req); err != nil {
		jsonError(w, 400, "invalid request")
		return
	}
	if req.Port == 0 {
		var existing model.WGServer
		_ = h.DB.Get(&existing, "SELECT * FROM wg_servers WHERE id=?", id)
		req.Port = existing.Port
	}
	name, err := cleanText("name", req.Name, 128)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	endpoint, err := validateHost("endpoint", req.Endpoint)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	port, err := validatePort("port", req.Port)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	dns, err := validateDNSList(req.DNS)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.Registry.Update(id, name, endpoint, port, dns); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	if len(req.Endpoints) > 0 {
		endpoints, err := validatedEndpoints(req.Endpoints, endpoint, port)
		if err != nil {
			jsonError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := h.replaceServerEndpoints(id, endpoints); err != nil {
			jsonError(w, 500, err.Error())
			return
		}
	}
	jsonOK(w, map[string]bool{"ok": true})
}

func (h *ServerHandler) listServerEndpoints(serverID string) ([]model.WGServerEndpoint, error) {
	var endpoints []model.WGServerEndpoint
	err := h.DB.Select(&endpoints, `
		SELECT * FROM wg_server_endpoints
		WHERE server_id = ?
		ORDER BY priority ASC, created_at ASC`, serverID)
	return endpoints, err
}

func (h *ServerHandler) replaceServerEndpoints(serverID string, endpoints []endpointRequest) error {
	tx, err := h.DB.Beginx()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM wg_server_endpoints WHERE server_id=?", serverID); err != nil {
		return err
	}
	for _, ep := range endpoints {
		enabled := true
		if ep.Enabled != nil {
			enabled = *ep.Enabled
		}
		if _, err := tx.Exec(`
			INSERT INTO wg_server_endpoints (id, server_id, name, host, port, priority, enabled)
			VALUES (?, ?, ?, ?, ?, ?, ?)`,
			uuid.NewString(), serverID, ep.Name, strings.TrimSpace(ep.Host), ep.Port, ep.Priority, enabled,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func normalizedEndpoints(input []endpointRequest, primaryHost string, primaryPort int) []endpointRequest {
	if primaryPort <= 0 {
		primaryPort = 51820
	}
	out := make([]endpointRequest, 0, len(input)+1)
	seenPriority := map[int]bool{}
	for _, ep := range input {
		ep.Host = strings.TrimSpace(ep.Host)
		if ep.Host == "" {
			continue
		}
		if ep.Port <= 0 {
			ep.Port = primaryPort
		}
		if ep.Name == "" {
			if ep.Priority == 0 {
				ep.Name = "Primary"
			} else {
				ep.Name = "Failover"
			}
		}
		for seenPriority[ep.Priority] {
			ep.Priority++
		}
		seenPriority[ep.Priority] = true
		out = append(out, ep)
	}
	if len(out) == 0 {
		enabled := true
		out = append(out, endpointRequest{
			Name:     "Primary",
			Host:     strings.TrimSpace(primaryHost),
			Port:     primaryPort,
			Priority: 0,
			Enabled:  &enabled,
		})
	}
	return out
}

func validatedEndpoints(input []endpointRequest, primaryHost string, primaryPort int) ([]endpointRequest, error) {
	endpoints := normalizedEndpoints(input, primaryHost, primaryPort)
	for i := range endpoints {
		host, err := validateHost("endpoint host", endpoints[i].Host)
		if err != nil {
			return nil, err
		}
		port, err := validatePort("endpoint port", endpoints[i].Port)
		if err != nil {
			return nil, err
		}
		name, err := cleanText("endpoint name", endpoints[i].Name, 64)
		if err != nil {
			return nil, err
		}
		endpoints[i].Host = host
		endpoints[i].Port = port
		endpoints[i].Name = name
	}
	return endpoints, nil
}

// Delete DELETE /admin/servers/{id}
func (h *ServerHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	// An external interface stays after its server is deleted. Its peers are the
	// live sessions; left there, they would keep their tunnels, and the interface
	// couldn't be added again.
	if inst, err := h.Registry.Get(id); err == nil && inst.Server.External {
		if err := inst.Manager.SyncAllPeers(nil); err != nil {
			log.Printf("warn: clear peers on %s: %v", inst.Server.InterfaceName, err)
		}
	}
	if err := h.Registry.Delete(id); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// ListGroups GET /admin/servers/{id}/groups — groups that have access to this server
func (h *ServerHandler) ListGroups(w http.ResponseWriter, r *http.Request) {
	serverID := chi.URLParam(r, "id")
	var groups []model.Group
	err := h.DB.Select(&groups,
		`SELECT `+model.GroupColumnsG+` FROM `+"`groups`"+` g
		 JOIN group_server_access gsa ON gsa.group_id = g.id
		 WHERE gsa.server_id = ? ORDER BY g.name`, serverID)
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, groups)
}

// AddGroup POST /admin/servers/{id}/groups
func (h *ServerHandler) AddGroup(w http.ResponseWriter, r *http.Request) {
	serverID := chi.URLParam(r, "id")
	var req struct {
		GroupID string `json:"group_id"`
	}
	if err := decode(r, &req); err != nil || req.GroupID == "" {
		jsonError(w, 400, "group_id required")
		return
	}
	if err := h.Registry.AddGroupServer(req.GroupID, serverID); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// RemoveGroup DELETE /admin/servers/{id}/groups/{gid}
func (h *ServerHandler) RemoveGroup(w http.ResponseWriter, r *http.Request) {
	serverID := chi.URLParam(r, "id")
	groupID := chi.URLParam(r, "gid")
	if err := h.Registry.RemoveGroupServer(groupID, serverID); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// ListUsers GET /admin/servers/{id}/users — users directly assigned to this server
func (h *ServerHandler) ListUsers(w http.ResponseWriter, r *http.Request) {
	serverID := chi.URLParam(r, "id")
	// Who they are, not their admin, 2FA or account state: that needs users.manage.
	users := []struct {
		ID        string `db:"id"         json:"id"`
		Username  string `db:"username"   json:"username"`
		Email     string `db:"email"      json:"email"`
		FirstName string `db:"first_name" json:"first_name"`
		LastName  string `db:"last_name"  json:"last_name"`
	}{}
	err := h.DB.Select(&users,
		`SELECT u.id, u.username, u.email, u.first_name, u.last_name FROM users u
		 JOIN user_server_access usa ON usa.user_id = u.id
		 WHERE usa.server_id = ? ORDER BY u.username`, serverID)
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, users)
}

// AddUser POST /admin/servers/{id}/users
func (h *ServerHandler) AddUser(w http.ResponseWriter, r *http.Request) {
	serverID := chi.URLParam(r, "id")
	var req struct {
		UserID string `json:"user_id"`
	}
	if err := decode(r, &req); err != nil || req.UserID == "" {
		jsonError(w, 400, "user_id required")
		return
	}
	// The database ignores case and trailing spaces in an ID, a comparison here
	// doesn't: use the ID as it is stored.
	var userID string
	err := h.DB.Get(&userID, "SELECT id FROM users WHERE id=?", req.UserID)
	if errors.Is(err, sql.ErrNoRows) {
		jsonError(w, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	if claims := claimsFrom(r); claims == nil || (!claims.IsAdmin && claims.UserID == userID) {
		jsonError(w, http.StatusForbidden, "you can't give yourself access to a server; ask a full admin")
		return
	}
	if err := h.Registry.AddUserServer(userID, serverID); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// RemoveUser DELETE /admin/servers/{id}/users/{uid}
func (h *ServerHandler) RemoveUser(w http.ResponseWriter, r *http.Request) {
	serverID := chi.URLParam(r, "id")
	userID := chi.URLParam(r, "uid")
	if !isFullAdmin(r) {
		var admins int
		if err := h.DB.Get(&admins, "SELECT COUNT(*) FROM users WHERE id=? AND is_admin=1", userID); err != nil {
			jsonError(w, 500, err.Error())
			return
		}
		if admins > 0 {
			jsonError(w, http.StatusForbidden, "only a full admin can take away a full admin's access")
			return
		}
	}
	if err := h.Registry.RemoveUserServer(userID, serverID); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	if _, err := h.DB.Exec("DELETE FROM user_bundle_access WHERE user_id=? AND server_id=?", userID, serverID); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// ListBundles GET /admin/servers/{id}/bundles — bundles attached to this server.
func (h *ServerHandler) ListBundles(w http.ResponseWriter, r *http.Request) {
	serverID := chi.URLParam(r, "id")
	type bundle struct {
		ID          string  `db:"id"          json:"id"`
		Name        string  `db:"name"        json:"name"`
		Description *string `db:"description" json:"description"`
	}
	var rows []bundle
	err := h.DB.Select(&rows, `
		SELECT rg.id, rg.name, rg.description
		FROM resource_groups rg
		JOIN server_bundle_access sba ON sba.bundle_id = rg.id
		WHERE sba.server_id = ?
		ORDER BY rg.name`, serverID)
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, rows)
}

// AddBundle POST /admin/servers/{id}/bundles  body: {bundle_id}
func (h *ServerHandler) AddBundle(w http.ResponseWriter, r *http.Request) {
	serverID := chi.URLParam(r, "id")
	var req struct {
		BundleID string `json:"bundle_id"`
	}
	if err := decode(r, &req); err != nil || req.BundleID == "" {
		jsonError(w, 400, "bundle_id required")
		return
	}
	if _, err := h.DB.Exec(
		"INSERT IGNORE INTO server_bundle_access (server_id, bundle_id) VALUES (?, ?)",
		serverID, req.BundleID,
	); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// RemoveBundle DELETE /admin/servers/{id}/bundles/{bid}
func (h *ServerHandler) RemoveBundle(w http.ResponseWriter, r *http.Request) {
	serverID := chi.URLParam(r, "id")
	bundleID := chi.URLParam(r, "bid")
	if _, err := h.DB.Exec(
		"DELETE FROM server_bundle_access WHERE server_id = ? AND bundle_id = ?",
		serverID, bundleID,
	); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	// A bundle no longer allowed on the server can't stay assigned on it.
	if _, err := h.DB.Exec(
		"DELETE FROM user_bundle_access WHERE server_id = ? AND bundle_id = ?",
		serverID, bundleID,
	); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}
