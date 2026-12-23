package admin

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/auth"
	"proidentity/internal/dashboard"
)

// DashboardHandler manages dashboards, their tiles (also those of resources
// and bundles), images, and who sees which dashboard.
type DashboardHandler struct {
	DB *sqlx.DB
	// Confirm checks that a new launcher is really the admin's.
	Confirm ConfirmFunc
}

// itemReq is an item as the panel sends it, with a Proof for a launcher.
type itemReq struct {
	dashboard.Item
	Proof
}

type dashboardOut struct {
	ID                string   `db:"id" json:"id"`
	Name              string   `db:"name" json:"name"`
	Description       *string  `db:"description" json:"description"`
	ShowResourceItems bool     `db:"show_resource_items" json:"show_resource_items"`
	SortOrder         int      `db:"sort_order" json:"sort_order"`
	ItemCount         int      `db:"item_count" json:"item_count"`
	UserIDs           []string `db:"-" json:"user_ids"`
	GroupIDs          []string `db:"-" json:"group_ids"`
}

func (h *DashboardHandler) load(where string, args ...any) ([]dashboardOut, error) {
	out := []dashboardOut{}
	if err := h.DB.Select(&out, `
		SELECT d.id, d.name, d.description, d.show_resource_items, d.sort_order,
		       (SELECT COUNT(*) FROM dashboard_items i WHERE i.owner_type='dashboard' AND i.owner_id=d.id) AS item_count
		FROM dashboards d `+where+` ORDER BY d.sort_order, d.name`, args...); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].UserIDs = []string{}
		out[i].GroupIDs = []string{}
		h.DB.Select(&out[i].UserIDs, "SELECT user_id FROM dashboard_users WHERE dashboard_id=? ORDER BY user_id", out[i].ID)
		h.DB.Select(&out[i].GroupIDs, "SELECT group_id FROM dashboard_groups WHERE dashboard_id=? ORDER BY group_id", out[i].ID)
	}
	return out, nil
}

func (h *DashboardHandler) one(w http.ResponseWriter, id string) {
	list, err := h.load("WHERE d.id=?", id)
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	if len(list) == 0 {
		jsonError(w, 404, "not found")
		return
	}
	jsonOK(w, list[0])
}

// GET /admin/dashboards
func (h *DashboardHandler) List(w http.ResponseWriter, r *http.Request) {
	list, err := h.load("")
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, list)
}

type dashboardReq struct {
	Name              *string `json:"name"`
	Description       *string `json:"description"`
	ShowResourceItems *bool   `json:"show_resource_items"`
	SortOrder         *int    `json:"sort_order"`
}

func cleanDescription(d *string, max int) (*string, error) {
	if d == nil {
		return nil, nil
	}
	v := strings.TrimSpace(*d)
	if v == "" {
		return nil, nil
	}
	if len([]rune(v)) > max {
		return nil, errors.New("the description is too long")
	}
	return &v, nil
}

// POST /admin/dashboards
func (h *DashboardHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req dashboardReq
	if err := decode(r, &req); err != nil || req.Name == nil {
		jsonError(w, 400, "name required")
		return
	}
	name, err := cleanText("name", *req.Name, 120)
	if err != nil {
		jsonError(w, 400, err.Error())
		return
	}
	desc, err := cleanDescription(req.Description, 1000)
	if err != nil {
		jsonError(w, 400, err.Error())
		return
	}
	show := true
	if req.ShowResourceItems != nil {
		show = *req.ShowResourceItems
	}
	order := 0
	if req.SortOrder != nil {
		order = *req.SortOrder
	}
	id := uuid.New().String()
	if _, err := h.DB.Exec("INSERT INTO dashboards (id, name, description, show_resource_items, sort_order) VALUES (?, ?, ?, ?, ?)",
		id, name, desc, show, order); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	h.one(w, id)
}

// PUT /admin/dashboards/{id}
func (h *DashboardHandler) Update(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !h.exists("dashboards", id) {
		jsonError(w, 404, "not found")
		return
	}
	var req dashboardReq
	if err := decode(r, &req); err != nil {
		jsonError(w, 400, "bad request")
		return
	}
	if req.Name != nil {
		name, err := cleanText("name", *req.Name, 120)
		if err != nil {
			jsonError(w, 400, err.Error())
			return
		}
		h.DB.Exec("UPDATE dashboards SET name=? WHERE id=?", name, id)
	}
	if req.Description != nil {
		desc, err := cleanDescription(req.Description, 1000)
		if err != nil {
			jsonError(w, 400, err.Error())
			return
		}
		h.DB.Exec("UPDATE dashboards SET description=? WHERE id=?", desc, id)
	}
	if req.ShowResourceItems != nil {
		h.DB.Exec("UPDATE dashboards SET show_resource_items=? WHERE id=?", *req.ShowResourceItems, id)
	}
	if req.SortOrder != nil {
		h.DB.Exec("UPDATE dashboards SET sort_order=? WHERE id=?", *req.SortOrder, id)
	}
	h.one(w, id)
}

// DELETE /admin/dashboards/{id}
func (h *DashboardHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	DeleteDashboardItemsOf(h.DB, dashboard.OwnerDashboard, id)
	h.DB.Exec("DELETE FROM dashboards WHERE id=?", id)
	jsonOK(w, map[string]bool{"ok": true})
}

// PUT /admin/dashboards/{id}/assignments: who sees it, replacing the lists.
func (h *DashboardHandler) SetAssignments(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !h.exists("dashboards", id) {
		jsonError(w, 404, "not found")
		return
	}
	var req struct {
		UserIDs  []string `json:"user_ids"`
		GroupIDs []string `json:"group_ids"`
	}
	if err := decode(r, &req); err != nil {
		jsonError(w, 400, "bad request")
		return
	}
	for _, u := range req.UserIDs {
		if !h.exists("users", u) {
			jsonError(w, 400, "unknown user "+u)
			return
		}
	}
	for _, g := range req.GroupIDs {
		if !h.exists("`groups`", g) {
			jsonError(w, 400, "unknown role "+g)
			return
		}
	}
	tx, err := h.DB.Beginx()
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	defer tx.Rollback()
	tx.Exec("DELETE FROM dashboard_users WHERE dashboard_id=?", id)
	tx.Exec("DELETE FROM dashboard_groups WHERE dashboard_id=?", id)
	for _, u := range req.UserIDs {
		if _, err := tx.Exec("INSERT IGNORE INTO dashboard_users (dashboard_id, user_id) VALUES (?, ?)", id, u); err != nil {
			jsonError(w, 500, err.Error())
			return
		}
	}
	for _, g := range req.GroupIDs {
		if _, err := tx.Exec("INSERT IGNORE INTO dashboard_groups (dashboard_id, group_id) VALUES (?, ?)", id, g); err != nil {
			jsonError(w, 500, err.Error())
			return
		}
	}
	if err := tx.Commit(); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	h.one(w, id)
}

func (h *DashboardHandler) exists(table, id string) bool {
	var n int
	h.DB.Get(&n, "SELECT COUNT(*) FROM "+table+" WHERE id=?", id)
	return n > 0
}

func (h *DashboardHandler) ownerExists(ownerType, ownerID string) bool {
	switch ownerType {
	case dashboard.OwnerDashboard:
		return h.exists("dashboards", ownerID)
	case dashboard.OwnerResource:
		return h.exists("resources", ownerID)
	case dashboard.OwnerBundle:
		return h.exists("resource_groups", ownerID)
	}
	return false
}

// GET /admin/dashboard-items?owner_type=&owner_id= : the items, with their images.
// Without owner_id: the number of items of every resource or bundle.
func (h *DashboardHandler) ListItems(w http.ResponseWriter, r *http.Request) {
	ownerType := r.URL.Query().Get("owner_type")
	ownerID := r.URL.Query().Get("owner_id")
	if ownerID == "" {
		var counts []struct {
			OwnerID string `db:"owner_id" json:"owner_id"`
			Count   int    `db:"n" json:"count"`
		}
		h.DB.Select(&counts, "SELECT owner_id, COUNT(*) AS n FROM dashboard_items WHERE owner_type=? GROUP BY owner_id", ownerType)
		out := map[string]int{}
		for _, c := range counts {
			out[c.OwnerID] = c.Count
		}
		jsonOK(w, map[string]any{"counts": out})
		return
	}
	items := []dashboard.Item{}
	if err := h.DB.Select(&items, "SELECT "+dashboard.ItemColumns+" FROM dashboard_items WHERE owner_type=? AND owner_id=? ORDER BY sort_order, created_at", ownerType, ownerID); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	images := map[string]string{}
	for _, it := range items {
		if it.ImageID != nil {
			if _, ok := images[*it.ImageID]; !ok {
				var img struct {
					ContentType string `db:"content_type"`
					Data        []byte `db:"data"`
				}
				if h.DB.Get(&img, "SELECT content_type, data FROM dashboard_images WHERE id=?", *it.ImageID) == nil {
					images[*it.ImageID] = dashboard.DataURL(img.ContentType, img.Data)
				}
			}
		}
	}
	jsonOK(w, map[string]any{"items": items, "images": images})
}

func (h *DashboardHandler) checkItem(it *dashboard.Item) error {
	if err := dashboard.Validate(it); err != nil {
		return err
	}
	if !h.ownerExists(it.OwnerType, it.OwnerID) {
		return errors.New("the dashboard, resource or bundle doesn't exist")
	}
	if it.ImageID != nil && !h.exists("dashboard_images", *it.ImageID) {
		return errors.New("the image doesn't exist; upload it again")
	}
	if len(it.URL) > dashboard.MaxURLLength { // encoding made it longer
		return errors.New("the address can have at most 2048 characters")
	}
	if it.ServerID != nil && !h.exists("wg_servers", *it.ServerID) {
		return errors.New("the server doesn't exist")
	}
	return nil
}

// A launcher starts programs on people's computers. Admins who may change the
// server's settings can change how one looks; what it opens is decided by a
// full admin only, who confirms it (see newLaunchTarget).
func (h *DashboardHandler) mayEditLaunchers(r *http.Request) bool {
	perms, isAdmin, err := callerPerms(h.DB, r)
	if err != nil {
		return false
	}
	if isAdmin {
		return true
	}
	for _, p := range perms {
		if p == auth.PermSystemSettings {
			return true
		}
	}
	return false
}

const launcherDenied = "app launchers need the Manage settings permission"

// newLaunchTarget decides about a target that no launcher had before. It
// answers the request itself when that isn't allowed. Call it last: the proof
// counts once.
func (h *DashboardHandler) newLaunchTarget(w http.ResponseWriter, r *http.Request, target string, proof Proof) bool {
	if !isFullAdmin(r) {
		jsonError(w, http.StatusForbidden, "only a full admin can add an app launcher or change what it opens")
		return false
	}
	if err := dashboard.CheckNewLaunchTarget(target); err != nil {
		jsonError(w, 400, err.Error())
		return false
	}
	return confirm(h.Confirm, w, r, ConfirmLauncher, proof)
}

// POST /admin/dashboard-items
func (h *DashboardHandler) CreateItem(w http.ResponseWriter, r *http.Request) {
	var req itemReq
	if err := decode(r, &req); err != nil {
		jsonError(w, 400, "bad request")
		return
	}
	it := req.Item
	if it.Kind == dashboard.KindLaunch && !h.mayEditLaunchers(r) {
		jsonError(w, http.StatusForbidden, launcherDenied)
		return
	}
	if err := h.checkItem(&it); err != nil {
		jsonError(w, 400, err.Error())
		return
	}
	if it.Kind == dashboard.KindLaunch && !h.newLaunchTarget(w, r, it.URL, req.Proof) {
		return
	}
	it.ID = uuid.New().String()
	var maxOrder sql.NullInt64
	h.DB.Get(&maxOrder, "SELECT MAX(sort_order) FROM dashboard_items WHERE owner_type=? AND owner_id=?", it.OwnerType, it.OwnerID)
	it.SortOrder = int(maxOrder.Int64) + 1
	if _, err := h.DB.NamedExec(`INSERT INTO dashboard_items
		(id, owner_type, owner_id, kind, title, description, url, icon, image_id, color, needs_vpn, server_id, sort_order)
		VALUES (:id, :owner_type, :owner_id, :kind, :title, :description, :url, :icon, :image_id, :color, :needs_vpn, :server_id, :sort_order)`, &it); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, it)
}

// PUT /admin/dashboard-items/{id}: replaces the item (its owner stays).
func (h *DashboardHandler) UpdateItem(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var cur dashboard.Item
	if err := h.DB.Get(&cur, "SELECT "+dashboard.ItemColumns+" FROM dashboard_items WHERE id=?", id); err != nil {
		jsonError(w, 404, "not found")
		return
	}
	var req itemReq
	if err := decode(r, &req); err != nil {
		jsonError(w, 400, "bad request")
		return
	}
	it := req.Item
	if (it.Kind == dashboard.KindLaunch || cur.Kind == dashboard.KindLaunch) && !h.mayEditLaunchers(r) {
		jsonError(w, http.StatusForbidden, launcherDenied)
		return
	}
	it.ID, it.OwnerType, it.OwnerID, it.SortOrder = cur.ID, cur.OwnerType, cur.OwnerID, cur.SortOrder
	if err := h.checkItem(&it); err != nil {
		jsonError(w, 400, err.Error())
		return
	}
	if it.Kind == dashboard.KindLaunch && (cur.Kind != dashboard.KindLaunch || it.URL != dashboard.EncodeLink(cur.URL)) &&
		!h.newLaunchTarget(w, r, it.URL, req.Proof) {
		return
	}
	if _, err := h.DB.NamedExec(`UPDATE dashboard_items SET kind=:kind, title=:title, description=:description,
		url=:url, icon=:icon, image_id=:image_id, color=:color, needs_vpn=:needs_vpn, server_id=:server_id WHERE id=:id`, &it); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	if cur.ImageID != nil && (it.ImageID == nil || *it.ImageID != *cur.ImageID) {
		dropUnusedImage(h.DB, *cur.ImageID)
	}
	jsonOK(w, it)
}

// DELETE /admin/dashboard-items/{id}
func (h *DashboardHandler) DeleteItem(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var img sql.NullString
	h.DB.Get(&img, "SELECT image_id FROM dashboard_items WHERE id=?", id)
	h.DB.Exec("DELETE FROM dashboard_items WHERE id=?", id)
	if img.Valid {
		dropUnusedImage(h.DB, img.String)
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// PUT /admin/dashboard-items/order {owner_type, owner_id, ids}: the new order.
func (h *DashboardHandler) Reorder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OwnerType string   `json:"owner_type"`
		OwnerID   string   `json:"owner_id"`
		IDs       []string `json:"ids"`
	}
	if err := decode(r, &req); err != nil {
		jsonError(w, 400, "bad request")
		return
	}
	for i, id := range req.IDs {
		h.DB.Exec("UPDATE dashboard_items SET sort_order=? WHERE id=? AND owner_type=? AND owner_id=?", i, id, req.OwnerType, req.OwnerID)
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// POST /admin/dashboard-images {data_url}: stores an image for tiles.
func (h *DashboardHandler) UploadImage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DataURL string `json:"data_url"`
	}
	if err := decode(r, &req); err != nil {
		jsonError(w, 400, "the image is too large or not readable")
		return
	}
	ct, data, err := dashboard.NormalizeImage(req.DataURL)
	if err != nil {
		jsonError(w, 400, err.Error())
		return
	}
	// Images uploaded but never put on a tile.
	h.DB.Exec(`DELETE FROM dashboard_images WHERE created_at < NOW() - INTERVAL 1 DAY
		AND id NOT IN (SELECT image_id FROM dashboard_items WHERE image_id IS NOT NULL)`)
	id := uuid.New().String()
	if _, err := h.DB.Exec("INSERT INTO dashboard_images (id, content_type, data) VALUES (?, ?, ?)", id, ct, data); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, map[string]string{"id": id, "data_url": dashboard.DataURL(ct, data)})
}

// GET /admin/dashboards/preview?user_id= : what that person's apps show.
func (h *DashboardHandler) Preview(w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("user_id")
	if !h.exists("users", userID) {
		jsonError(w, 404, "user not found")
		return
	}
	p, err := dashboard.Build(h.DB, userID)
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, p)
}

// GET /admin/dashboards/options: the built-in icons and colors, the app
// schemes a launcher may use, and the servers a "needs VPN" tile can name.
func (h *DashboardHandler) Options(w http.ResponseWriter, r *http.Request) {
	servers := []struct {
		ID   string `db:"id" json:"id"`
		Name string `db:"name" json:"name"`
	}{}
	h.DB.Select(&servers, "SELECT id, name FROM wg_servers ORDER BY name")
	jsonOK(w, map[string]any{"icons": dashboard.Icons, "colors": dashboard.Colors, "servers": servers,
		"launch_schemes": dashboard.LaunchSchemes, "may_edit_launchers": h.mayEditLaunchers(r),
		// Adding a launcher or changing its target also needs a confirmation.
		"may_add_launchers": isFullAdmin(r)})
}

// DeleteDashboardItemsOf removes the items of a deleted dashboard, resource or
// bundle, and their images when nothing else uses them.
func DeleteDashboardItemsOf(db *sqlx.DB, ownerType, ownerID string) {
	var imgs []string
	db.Select(&imgs, "SELECT DISTINCT image_id FROM dashboard_items WHERE owner_type=? AND owner_id=? AND image_id IS NOT NULL", ownerType, ownerID)
	db.Exec("DELETE FROM dashboard_items WHERE owner_type=? AND owner_id=?", ownerType, ownerID)
	for _, id := range imgs {
		dropUnusedImage(db, id)
	}
}

func dropUnusedImage(db *sqlx.DB, id string) {
	db.Exec("DELETE FROM dashboard_images WHERE id=? AND NOT EXISTS (SELECT 1 FROM dashboard_items WHERE image_id=?)", id, id)
}
