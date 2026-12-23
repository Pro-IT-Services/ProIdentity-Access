package admin

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/auth"
	"proidentity/internal/model"
)

type GroupHandler struct{ DB *sqlx.DB }

// canChangeRole reports whether the caller may change or delete role id. A
// delegated admin may not touch a role they belong to (that would let them
// grant themselves anything) or a role holding permissions they lack.
func (h *GroupHandler) canChangeRole(r *http.Request, id string) bool {
	mine, full, err := callerPerms(h.DB, r)
	if err != nil {
		return false
	}
	if full {
		return true
	}
	var member int
	if err := h.DB.Get(&member, "SELECT COUNT(*) FROM user_groups WHERE user_id=? AND group_id=?", claimsFrom(r).UserID, id); err != nil || member > 0 {
		return false
	}
	var raw *string
	if err := h.DB.Get(&raw, "SELECT permissions FROM `groups` WHERE id=?", id); err != nil {
		return false
	}
	return auth.IsSubset(auth.DecodePerms(raw), mine)
}

// listRow extends model.Group with permissions decoded from JSON.
type listRow struct {
	model.Group
	PermissionsRaw *string `db:"permissions"`
}

func (h *GroupHandler) List(w http.ResponseWriter, r *http.Request) {
	rows := []listRow{}
	h.DB.Select(&rows, "SELECT *, permissions FROM `groups` ORDER BY name")
	out := make([]map[string]any, 0, len(rows))
	for _, gr := range rows {
		var perms []string
		if gr.PermissionsRaw != nil && *gr.PermissionsRaw != "" {
			_ = json.Unmarshal([]byte(*gr.PermissionsRaw), &perms)
		}
		out = append(out, map[string]any{
			"id":          gr.ID,
			"name":        gr.Name,
			"description": gr.Description,
			"created_at":  gr.CreatedAt,
			"permissions": perms,
		})
	}
	jsonOK(w, out)
}

func (h *GroupHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string  `json:"name"`
		Description *string `json:"description"`
	}
	if err := decode(r, &req); err != nil || req.Name == "" {
		jsonError(w, 400, "name required")
		return
	}
	id := uuid.New().String()
	_, err := h.DB.Exec("INSERT INTO `groups` (id, name, description) VALUES (?, ?, ?)",
		id, req.Name, req.Description)
	if err != nil {
		jsonError(w, 400, "name already exists")
		return
	}
	var g model.Group
	h.DB.Get(&g, "SELECT "+model.GroupColumns+" FROM `groups` WHERE id=?", id)
	jsonOK(w, g)
}

func (h *GroupHandler) Get(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var g model.Group
	if err := h.DB.Get(&g, "SELECT "+model.GroupColumns+" FROM `groups` WHERE id=?", id); err != nil {
		jsonError(w, 404, "not found")
		return
	}
	jsonOK(w, g)
}

func (h *GroupHandler) Update(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
	}
	decode(r, &req)
	// A stronger role under a weaker one's name would be handed out by mistake.
	if !h.canChangeRole(r, id) {
		jsonError(w, http.StatusForbidden, "not allowed to change this role")
		return
	}
	if req.Name != nil {
		h.DB.Exec("UPDATE `groups` SET name=? WHERE id=?", *req.Name, id)
	}
	if req.Description != nil {
		h.DB.Exec("UPDATE `groups` SET description=? WHERE id=?", *req.Description, id)
	}
	var g model.Group
	h.DB.Get(&g, "SELECT "+model.GroupColumns+" FROM `groups` WHERE id=?", id)
	jsonOK(w, g)
}

func (h *GroupHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !h.canChangeRole(r, id) {
		jsonError(w, http.StatusForbidden, "not allowed to change this role")
		return
	}
	h.DB.Exec("DELETE FROM `groups` WHERE id=?", id)
	jsonOK(w, map[string]bool{"ok": true})
}

// PUT /admin/groups/{id}/permissions  body: {"permissions": ["users.manage", ...]}
func (h *GroupHandler) UpdatePermissions(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Permissions []string `json:"permissions"`
	}
	if err := decode(r, &req); err != nil {
		jsonError(w, 400, "invalid body")
		return
	}
	if req.Permissions == nil {
		req.Permissions = []string{}
	}
	perms := make([]auth.Perm, 0, len(req.Permissions))
	for _, p := range req.Permissions {
		if !auth.IsKnownPerm(auth.Perm(p)) {
			jsonError(w, 400, "unknown permission: "+p)
			return
		}
		perms = append(perms, auth.Perm(p))
	}
	if !h.canChangeRole(r, id) {
		jsonError(w, http.StatusForbidden, "not allowed to change this role")
		return
	}
	if mine, full, err := callerPerms(h.DB, r); err != nil || (!full && !auth.IsSubset(perms, mine)) {
		jsonError(w, http.StatusForbidden, "cannot grant permissions you don't have")
		return
	}
	b, err := json.Marshal(req.Permissions)
	if err != nil {
		jsonError(w, 500, "marshal")
		return
	}
	if _, err := h.DB.Exec("UPDATE `groups` SET permissions=? WHERE id=?", string(b), id); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// Resource-group access management
func (h *GroupHandler) ListAccess(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	rgs := []model.ResourceGroup{}
	h.DB.Select(&rgs, `
		SELECT rg.* FROM resource_groups rg
		JOIN group_access ga ON ga.resource_group_id = rg.id
		WHERE ga.group_id = ?`, id)
	jsonOK(w, rgs)
}

func (h *GroupHandler) AddAccess(w http.ResponseWriter, r *http.Request) {
	groupID := chi.URLParam(r, "id")
	var req struct{ ResourceGroupID string `json:"resource_group_id"` }
	decode(r, &req)
	h.DB.Exec("INSERT IGNORE INTO group_access (group_id, resource_group_id) VALUES (?, ?)",
		groupID, req.ResourceGroupID)
	jsonOK(w, map[string]bool{"ok": true})
}

func (h *GroupHandler) RemoveAccess(w http.ResponseWriter, r *http.Request) {
	groupID := chi.URLParam(r, "id")
	rgID := chi.URLParam(r, "rgid")
	h.DB.Exec("DELETE FROM group_access WHERE group_id=? AND resource_group_id=?", groupID, rgID)
	jsonOK(w, map[string]bool{"ok": true})
}
