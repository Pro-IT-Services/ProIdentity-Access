package admin

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/audit"
	"proidentity/internal/auth"
	"proidentity/internal/model"
	"proidentity/internal/notify"
)

type UserHandler struct {
	DB *sqlx.DB
	// EndSessions / EndServerSessions tear down live VPN sessions (and their
	// one-time configs) when a user loses access. Optional.
	EndSessions func(userID string)
	// Notify may be nil: its methods then do nothing.
	Notify *notify.Service
	// Confirm checks that a protected change is really the admin's.
	Confirm ConfirmFunc
	// PushAccount, when set, makes sure the user has a ProIdentity account.
	PushAccount       func(userID string)
	EndServerSessions func(userID, serverID string)
}

func (h *UserHandler) canManageAdminTarget(r *http.Request, userID string) bool {
	return CanManageAccount(h.DB, r, userID)
}

// CanManageItemsOf reports whether the caller may remove what belongs to the
// account ownerID, such as a device or a stored profile: their own, and those of
// accounts they may change.
func CanManageItemsOf(db *sqlx.DB, r *http.Request, ownerID string) bool {
	// By the ID as stored: the database ignores case and trailing spaces in one.
	var stored string
	if err := db.Get(&stored, "SELECT id FROM users WHERE id=?", ownerID); err != nil {
		return isFullAdmin(r)
	}
	if claims := claimsFrom(r); claims != nil && claims.UserID == stored {
		return true
	}
	return CanManageAccount(db, r, stored)
}

// CanManageAccount reports whether the caller may change the account
// userID. Full admins may change anyone. A delegated admin may not change a
// full admin, their own account (that would let them grant themselves roles
// or reset their own 2FA here), or anyone whose permissions they don't all
// hold themselves.
func CanManageAccount(db *sqlx.DB, r *http.Request, userID string) bool {
	claims := claimsFrom(r)
	if claims == nil {
		return false
	}
	if claims.IsAdmin {
		return true
	}
	// The database ignores case and trailing spaces in an ID, a comparison here
	// doesn't: compare the ID as it is stored, or another spelling of one's own
	// would pass for someone else's.
	var target struct {
		ID      string `db:"id"`
		IsAdmin bool   `db:"is_admin"`
	}
	if err := db.Get(&target, "SELECT id, is_admin FROM users WHERE id=?", userID); err != nil || target.IsAdmin || target.ID == claims.UserID {
		return false
	}
	mine, _, err := callerPerms(db, r)
	if err != nil {
		return false
	}
	theirs, err := auth.LoadUserPermissions(db, userID, false)
	if err != nil {
		return false
	}
	return auth.IsSubset(theirs, mine)
}

// canAssignRole reports whether the caller may add or remove role groupID on
// someone: changing role membership needs roles.manage, and a delegated admin
// can only hand out roles whose permissions they all hold.
func (h *UserHandler) canAssignRole(r *http.Request, groupID string) bool {
	mine, full, err := callerPerms(h.DB, r)
	if err != nil {
		return false
	}
	if full {
		return true
	}
	if !hasPerm(mine, auth.PermRolesManage) {
		return false
	}
	var raw *string
	if err := h.DB.Get(&raw, "SELECT permissions FROM `groups` WHERE id=?", groupID); err != nil {
		return false
	}
	return auth.IsSubset(auth.DecodePerms(raw), mine)
}

// loginNameTaken reports whether name is already another account's username or
// email. People sign in with either, so the two share one namespace.
func (h *UserHandler) loginNameTaken(name, exceptID string) bool {
	var n int
	if err := h.DB.Get(&n, "SELECT COUNT(*) FROM users WHERE (username=? OR email=?) AND id<>?", name, name, exceptID); err != nil {
		return false
	}
	return n > 0
}

func requireFullAdmin(w http.ResponseWriter, r *http.Request) bool {
	claims := claimsFrom(r)
	if claims == nil || !claims.IsAdmin {
		jsonError(w, http.StatusForbidden, "full admin required")
		return false
	}
	return true
}

// GET /api/v1/admin/users
func (h *UserHandler) List(w http.ResponseWriter, r *http.Request) {
	users := []model.User{}
	if err := h.DB.Select(&users, "SELECT * FROM users ORDER BY created_at DESC"); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, users)
}

// POST /api/v1/admin/users
func (h *UserHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username  string `json:"username"`
		Email     string `json:"email"`
		Password  string `json:"password"`
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
		IsAdmin   bool   `json:"is_admin"`
		Proof
	}
	if err := decode(r, &req); err != nil || req.Username == "" || req.Password == "" {
		jsonError(w, 400, "username and password required")
		return
	}
	annotateAccount(r, "user.create", "", req.Username, req.IsAdmin, nil)
	if req.IsAdmin && !requireFullAdmin(w, r) {
		return
	}
	if h.loginNameTaken(req.Username, "") || (req.Email != "" && h.loginNameTaken(req.Email, "")) {
		jsonError(w, 400, "username or email already exists")
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		jsonError(w, 500, "hash error")
		return
	}
	// A new full admin could confirm any other protected change. Asked for last,
	// as a code or approval counts only once.
	if req.IsAdmin && !confirm(h.Confirm, w, r, ConfirmAdminAccount, req.Proof) {
		return
	}
	id := uuid.New().String()
	_, err = h.DB.Exec(`
		INSERT INTO users (id, username, email, first_name, last_name, password_hash, is_admin, is_active, must_change_password, setup_complete)
		VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, 0)`,
		id, req.Username, req.Email, req.FirstName, req.LastName, hash, req.IsAdmin)
	if err != nil {
		jsonError(w, 400, "username or email already exists")
		return
	}
	annotateAccount(r, "user.create", id, req.Username, req.IsAdmin, nil)
	if req.IsAdmin {
		h.alert(r, notify.AdminGranted, id, "A new full admin account was created.")
	}
	var user model.User
	if h.PushAccount != nil {
		h.PushAccount(id)
	}
	h.DB.Get(&user, "SELECT * FROM users WHERE id=?", id)
	jsonOK(w, user)
}

// GET /api/v1/admin/users/{id}
func (h *UserHandler) Get(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var user model.User
	if err := h.DB.Get(&user, "SELECT * FROM users WHERE id=?", id); err != nil {
		jsonError(w, 404, "not found")
		return
	}
	jsonOK(w, user)
}

// PUT /api/v1/admin/users/{id}
func (h *UserHandler) Update(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Email       *string `json:"email"`
		Password    *string `json:"password"`
		FirstName   *string `json:"first_name"`
		LastName    *string `json:"last_name"`
		IsAdmin     *bool   `json:"is_admin"`
		IsActive    *bool   `json:"is_active"`
		DisableTOTP *bool   `json:"disable_totp"`
		Proof
	}
	if err := decode(r, &req); err != nil {
		jsonError(w, 400, "bad request")
		return
	}
	if !h.canManageAdminTarget(r, id) {
		jsonError(w, http.StatusForbidden, "not allowed to manage this account")
		return
	}
	var cur struct {
		ID       string `db:"id"`
		Username string `db:"username"`
		Email    string `db:"email"`
		IsAdmin  bool   `db:"is_admin"`
		IsActive bool   `db:"is_active"`
		Has2FA   bool   `db:"totp_enabled"`
		Method   string `db:"totp_method"`
	}
	if err := h.DB.Get(&cur, "SELECT id, username, email, is_admin, is_active, totp_enabled, totp_method FROM users WHERE id=?", id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			jsonError(w, 404, "not found")
			return
		}
		jsonError(w, 500, err.Error())
		return
	}
	id = cur.ID // as stored, whatever spelling was asked for
	self := claimsFrom(r).UserID == id
	newEmail := req.Email != nil && *req.Email != cur.Email
	newPassword := req.Password != nil
	promote := req.IsAdmin != nil && *req.IsAdmin && !cur.IsAdmin
	demote := req.IsAdmin != nil && !*req.IsAdmin && cur.IsAdmin
	disable := req.IsActive != nil && !*req.IsActive && cur.IsActive
	enable := req.IsActive != nil && *req.IsActive && !cur.IsActive
	reset2FA := req.DisableTOTP != nil && *req.DisableTOTP
	// ProIdentity 2FA is linked by email, so it is linked again from the new one.
	unlink2FA := newEmail && cur.Has2FA && cur.Method == "proidentity"

	var changed []string
	for _, c := range []struct {
		on   bool
		what string
	}{
		{newEmail, "email"}, {newPassword, "password"},
		{promote, "made full admin"}, {demote, "no longer full admin"},
		{disable, "disabled"}, {enable, "enabled"}, {reset2FA || unlink2FA, "2FA reset"},
	} {
		if c.on {
			changed = append(changed, c.what)
		}
	}
	annotateAccount(r, "user.update", id, cur.Username, cur.IsAdmin || promote, changed)

	// Everything that can be refused comes before the first write, so that a
	// refused edit changes nothing. The panel sends is_admin with every edit:
	// only a real change needs a full admin.
	if (promote || demote) && !requireFullAdmin(w, r) {
		return
	}
	if newEmail && *req.Email != "" && h.loginNameTaken(*req.Email, id) {
		jsonError(w, 400, "email already in use")
		return
	}
	var hash string
	if newPassword {
		var err error
		if hash, err = auth.HashPassword(*req.Password); err != nil {
			jsonError(w, 500, "hash error")
			return
		}
	}
	// One confirmation covers the whole request, as a code or approval counts
	// only once.
	action := ""
	// The email is who ProIdentity sends this account's sign-in approvals
	// to, and for ProIdentity 2FA whose codes count: on an account with 2FA
	// any change to it, down to a byte, costs the same proof as turning 2FA
	// off.
	if reset2FA || (newEmail && cur.Has2FA) {
		action = ConfirmDisable2FA
	}
	// Whoever is a full admin, or can sign in as one, could confirm any other
	// protected change. The email counts too: approvals and 2FA in the
	// ProIdentity app follow it.
	if promote || ((newPassword || newEmail) && cur.IsAdmin) {
		action = ConfirmAdminAccount
	}
	if action != "" && !confirm(h.Confirm, w, r, action, req.Proof) {
		return
	}
	h.alertRecipientChange(r, id, req.Email, req.IsAdmin, req.IsActive, false)

	var sets []string
	var args []any
	set := func(columns string, values ...any) {
		sets, args = append(sets, columns), append(args, values...)
	}
	if newEmail {
		set("email=?, push_auth_sync_status=NULL, push_auth_sync_error=NULL", *req.Email)
	}
	if newPassword {
		// A password an admin set is temporary: on a server that requires 2FA,
		// the person chooses their own at the next sign-in. Admins resetting
		// their own aren't asked again.
		set("password_hash=?, must_change_password=?", hash, !self)
	}
	if req.FirstName != nil {
		set("first_name=?", *req.FirstName)
	}
	if req.LastName != nil {
		set("last_name=?", *req.LastName)
	}
	if promote || demote {
		set("is_admin=?", promote)
	}
	if disable || enable {
		set("is_active=?", enable)
	}
	if reset2FA || unlink2FA {
		// On a server that requires 2FA, the person sets it up again at the next sign-in.
		set("totp_enabled=0, totp_secret=NULL, totp_pending_secret=NULL, totp_method='local', setup_complete=0")
	}
	credentials := newPassword || reset2FA || unlink2FA
	if credentials || disable || enable {
		// Ends every token the user holds: a reset is often the response to a
		// compromise, and enabling an account again must not bring old
		// sign-ins back. Also when enabling, as versions up to 0.7.36 disabled
		// accounts without this.
		set("token_version=token_version+1")
	}
	tx, err := h.DB.Beginx()
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	defer tx.Rollback()
	if len(sets) > 0 {
		if _, err := tx.Exec("UPDATE users SET "+strings.Join(sets, ", ")+" WHERE id=?", append(args, id)...); err != nil {
			if newEmail && h.loginNameTaken(*req.Email, id) {
				jsonError(w, 400, "email already in use")
				return
			}
			jsonError(w, 500, err.Error())
			return
		}
	}
	// A passkey signs in without a password or 2FA, so one that a stranger holds
	// would survive the reset. Admins keep their own when they change their own
	// password here.
	if credentials && !self {
		if _, err := tx.Exec("DELETE FROM passkeys WHERE user_id=?", id); err != nil {
			jsonError(w, 500, err.Error())
			return
		}
	}
	if err := tx.Commit(); err != nil {
		jsonError(w, 500, err.Error())
		return
	}

	if newEmail && h.PushAccount != nil {
		h.PushAccount(id)
	}
	if newPassword {
		h.alert(r, notify.PasswordChanged, id, "An admin set a new password.")
	}
	if promote {
		h.alert(r, notify.AdminGranted, id, "The account is now a full admin.")
	}
	off := notify.Event{Kind: notify.TwoFactorOff, UserID: id, Actor: actorName(r), FullAdmin: cur.IsAdmin}
	if cur.Has2FA && reset2FA {
		off.Note = "An admin turned 2FA off for the account."
		h.Notify.Emit(off)
	} else if unlink2FA {
		off.Note = "An admin changed the email address, which 2FA in the ProIdentity app was linked to."
		h.Notify.Emit(off)
	}
	// Not one's own: the admin may be connected through it right now, and it
	// ends by itself once the app has to sign in again.
	if h.EndSessions != nil && ((req.IsActive != nil && !*req.IsActive) || (credentials && !self)) {
		h.EndSessions(id)
	}
	var user model.User
	h.DB.Get(&user, "SELECT * FROM users WHERE id=?", id)
	jsonOK(w, user)
}

// DELETE /api/v1/admin/users/{id}
func (h *UserHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !h.canManageAdminTarget(r, id) {
		jsonError(w, http.StatusForbidden, "not allowed to manage this account")
		return
	}
	var target struct {
		Username string `db:"username"`
		IsAdmin  bool   `db:"is_admin"`
	}
	_ = h.DB.Get(&target, "SELECT username, is_admin FROM users WHERE id=?", id)
	annotateAccount(r, "user.delete", id, target.Username, target.IsAdmin, nil)
	h.alertRecipientChange(r, id, nil, nil, nil, true)
	var monitored int
	_ = h.DB.Get(&monitored, "SELECT COUNT(*) FROM users WHERE id=? AND (notify_login=1 OR notify_connect=1 OR notify_disconnect=1)", id)
	if monitored > 0 {
		h.Notify.SystemNow(r.Context(), notify.Event{Kind: notify.MonitoringOff, UserID: id, Actor: actorName(r), Note: "The monitored account is being deleted."})
	}
	// End live tunnels first: deleting the user cascades away the session
	// rows, which would leave their peers on the interface.
	if h.EndSessions != nil {
		h.EndSessions(id)
	}
	h.DB.Exec("DELETE FROM users WHERE id=?", id)
	jsonOK(w, map[string]bool{"ok": true})
}

// passkeyRow is a passkey as an admin sees it.
type passkeyRow struct {
	ID        string    `db:"id" json:"id"`
	Name      string    `db:"name" json:"name"`
	CreatedAt time.Time `db:"created_at" json:"created_at"`
	// LastUsed comes from the audit log, so it is missing for a passkey that
	// wasn't used since sign-ins name it, or whose entries were cleaned up.
	LastUsed *time.Time `db:"-" json:"last_used,omitempty"`
}

// GET /api/v1/admin/users/{id}/passkeys
func (h *UserHandler) ListPasskeys(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !h.canManageAdminTarget(r, id) {
		jsonError(w, http.StatusForbidden, "not allowed to manage this account")
		return
	}
	rows := []passkeyRow{}
	if err := h.DB.Select(&rows, "SELECT id, name, created_at FROM passkeys WHERE user_id=? ORDER BY created_at", id); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	for i := range rows {
		_ = h.DB.Get(&rows[i].LastUsed, `SELECT MAX(ts) FROM audit_logs
			WHERE target_type='user' AND target_id=? AND action='auth.login.passkey' AND detail LIKE ?`, id, "%"+rows[i].ID+"%")
	}
	jsonOK(w, rows)
}

// DELETE /api/v1/admin/users/{id}/passkeys/{pid}
func (h *UserHandler) RemovePasskey(w http.ResponseWriter, r *http.Request) {
	id, passkeyID := chi.URLParam(r, "id"), chi.URLParam(r, "pid")
	if !h.canManageAdminTarget(r, id) {
		jsonError(w, http.StatusForbidden, "not allowed to manage this account")
		return
	}
	// The profile page removes one's own without ending the session in use.
	if err := h.DB.Get(&id, "SELECT id FROM users WHERE id=?", id); err != nil && !errors.Is(err, sql.ErrNoRows) {
		jsonError(w, 500, err.Error())
		return
	}
	if claimsFrom(r).UserID == id {
		jsonError(w, 400, "remove your own passkeys on your Profile page")
		return
	}
	var found struct {
		Username string `db:"username"`
		Name     string `db:"name"`
	}
	if err := h.DB.Get(&found, "SELECT u.username, p.name FROM passkeys p JOIN users u ON u.id = p.user_id WHERE p.id=? AND p.user_id=?", passkeyID, id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			jsonError(w, 404, "not found")
			return
		}
		jsonError(w, 500, err.Error())
		return
	}
	audit.Annotate(r, func(p *audit.PerRequest) {
		p.Action, p.TargetType, p.TargetID, p.TargetLabel = "user.passkey.remove", "user", id, found.Username
		p.Detail = map[string]string{"passkey_id": passkeyID, "passkey": found.Name}
	})
	tx, err := h.DB.Beginx()
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	defer tx.Rollback()
	// Whoever signed in with it is signed out too, and loses the VPN. The account
	// first, as in Update, so that the two can't lock each other out.
	if _, err := tx.Exec("UPDATE users SET token_version=token_version+1 WHERE id=?", id); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	if _, err := tx.Exec("DELETE FROM passkeys WHERE id=? AND user_id=?", passkeyID, id); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	if err := tx.Commit(); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	if h.EndSessions != nil {
		h.EndSessions(id)
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// GET /api/v1/admin/users/{id}/groups
func (h *UserHandler) ListGroups(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	groups := []model.Group{}
	if err := h.DB.Select(&groups, `
		SELECT `+model.GroupColumnsG+` FROM `+"`groups`"+` g
		JOIN user_groups ug ON ug.group_id = g.id
		WHERE ug.user_id = ? ORDER BY g.name`, id); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not load the roles")
		return
	}
	jsonOK(w, groups)
}

// POST /api/v1/admin/users/{id}/groups
func (h *UserHandler) AddGroup(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "id")
	if !h.canManageAdminTarget(r, userID) {
		jsonError(w, http.StatusForbidden, "not allowed to manage this account")
		return
	}
	var req struct {
		GroupID string `json:"group_id"`
	}
	if err := decode(r, &req); err != nil || req.GroupID == "" {
		jsonError(w, 400, "group_id required")
		return
	}
	if !h.canAssignRole(r, req.GroupID) {
		jsonError(w, http.StatusForbidden, "not allowed to assign this role")
		return
	}
	res, err := h.DB.Exec("INSERT IGNORE INTO user_groups (user_id, group_id) VALUES (?, ?)", userID, req.GroupID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "could not assign the role")
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		var role string
		_ = h.DB.Get(&role, "SELECT name FROM `groups` WHERE id=?", req.GroupID)
		h.alert(r, notify.RoleGranted, userID, "Role given: "+role+".")
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// DELETE /api/v1/admin/users/{id}/groups/{gid}
func (h *UserHandler) RemoveGroup(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "id")
	if !h.canManageAdminTarget(r, userID) {
		jsonError(w, http.StatusForbidden, "not allowed to manage this account")
		return
	}
	groupID := chi.URLParam(r, "gid")
	if !h.canAssignRole(r, groupID) {
		jsonError(w, http.StatusForbidden, "not allowed to assign this role")
		return
	}
	h.DB.Exec("DELETE FROM user_groups WHERE user_id=? AND group_id=?", userID, groupID)
	jsonOK(w, map[string]bool{"ok": true})
}

// ListServers GET /admin/users/{id}/servers — servers this user can connect to.
func (h *UserHandler) ListServers(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "id")
	type srv struct {
		ID     string `db:"id"     json:"id"`
		Name   string `db:"name"   json:"name"`
		Subnet string `db:"subnet" json:"subnet"`
	}
	rows := []srv{}
	err := h.DB.Select(&rows, `
		SELECT s.id, s.name, s.subnet
		FROM wg_servers s
		JOIN user_server_access usa ON usa.server_id = s.id
		WHERE usa.user_id = ? AND s.is_active = 1
		ORDER BY s.name`, userID)
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, rows)
}

// AddServer POST /admin/users/{id}/servers  body: {server_id}
func (h *UserHandler) AddServer(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "id")
	if !h.canManageAdminTarget(r, userID) {
		jsonError(w, http.StatusForbidden, "not allowed to manage this account")
		return
	}
	var req struct {
		ServerID string `json:"server_id"`
	}
	if err := decode(r, &req); err != nil || req.ServerID == "" {
		jsonError(w, 400, "server_id required")
		return
	}
	h.DB.Exec("INSERT IGNORE INTO user_server_access (user_id, server_id) VALUES (?, ?)", userID, req.ServerID)
	jsonOK(w, map[string]bool{"ok": true})
}

// RemoveServer DELETE /admin/users/{id}/servers/{sid}
func (h *UserHandler) RemoveServer(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "id")
	if !h.canManageAdminTarget(r, userID) {
		jsonError(w, http.StatusForbidden, "not allowed to manage this account")
		return
	}
	sID := chi.URLParam(r, "sid")
	h.DB.Exec("DELETE FROM user_server_access WHERE user_id=? AND server_id=?", userID, sID)
	// Drop the per-server bundle grants too, so re-adding the server later
	// doesn't silently bring back bundles nobody re-assigned.
	h.DB.Exec("DELETE FROM user_bundle_access WHERE user_id=? AND server_id=?", userID, sID)
	if h.EndServerSessions != nil {
		h.EndServerSessions(userID, sID)
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// reachRow is one (resource, bundle, server) tuple in the user's reach set.
// The Role* fields are kept (always nil) for transitional UI compatibility.
type reachRow struct {
	ResourceID   string  `db:"resource_id"   json:"resource_id"`
	ResourceName string  `db:"resource_name" json:"resource_name"`
	IPAddress    string  `db:"ip_address"    json:"ip_address"`
	Type         string  `db:"resource_type" json:"type"`
	Mask         *int    `db:"mask"          json:"mask"`
	Ports        *string `db:"ports"         json:"ports"`
	BundleID     string  `db:"bundle_id"     json:"bundle_id"`
	BundleName   string  `db:"bundle_name"   json:"bundle_name"`
	ServerID     string  `db:"server_id"     json:"server_id"`
	ServerName   string  `db:"server_name"   json:"server_name"`
	ServerSubnet string  `db:"server_subnet" json:"server_subnet"`
}

// GET /api/v1/admin/users/{id}/reach — flattened access set with provenance.
// Flow: Person -> Server -> user_bundle_access -> Bundle -> Resource.
func (h *UserHandler) Reach(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "id")
	rows := []reachRow{}
	err := h.DB.Select(&rows, `
		SELECT
			r.id          AS resource_id,
			r.name        AS resource_name,
			r.ip_address  AS ip_address,
			r.type        AS resource_type,
			r.mask        AS mask,
			r.ports       AS ports,
			rg.id         AS bundle_id,
			rg.name       AS bundle_name,
			s.id          AS server_id,
			s.name        AS server_name,
			s.subnet      AS server_subnet
		FROM resources r
		JOIN resource_group_members rgm ON rgm.resource_id = r.id
		JOIN resource_groups rg         ON rg.id = rgm.resource_group_id
		JOIN user_bundle_access uba     ON uba.bundle_id = rg.id
		JOIN wg_servers s               ON s.id = uba.server_id AND s.is_active = 1
		WHERE uba.user_id = ?
		ORDER BY s.name, rg.name, r.name`, userID)
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, rows)
}

// ListBundles GET /admin/users/{id}/servers/{sid}/bundles — bundles assigned to this user on this server.
func (h *UserHandler) ListBundles(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "id")
	serverID := chi.URLParam(r, "sid")
	type row struct {
		ID   string `db:"id"   json:"id"`
		Name string `db:"name" json:"name"`
		Desc string `db:"description" json:"description"`
	}
	var rows []row
	err := h.DB.Select(&rows, `
		SELECT rg.id, rg.name, rg.description
		FROM resource_groups rg
		JOIN user_bundle_access uba ON uba.bundle_id = rg.id
		WHERE uba.user_id = ? AND uba.server_id = ?
		ORDER BY rg.name`, userID, serverID)
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	jsonOK(w, rows)
}

// AddBundle POST /admin/users/{id}/servers/{sid}/bundles  body: {bundle_id}
func (h *UserHandler) AddBundle(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "id")
	if !h.canManageAdminTarget(r, userID) {
		jsonError(w, http.StatusForbidden, "not allowed to manage this account")
		return
	}
	serverID := chi.URLParam(r, "sid")
	var req struct {
		BundleID string `json:"bundle_id"`
	}
	if err := decode(r, &req); err != nil || req.BundleID == "" {
		jsonError(w, 400, "bundle_id required")
		return
	}
	// Validate: bundle must be allowed on this server.
	var count int
	h.DB.Get(&count, "SELECT COUNT(*) FROM server_bundle_access WHERE server_id=? AND bundle_id=?", serverID, req.BundleID)
	if count == 0 {
		jsonError(w, 400, "bundle is not allowed on this server")
		return
	}
	h.DB.Exec("INSERT IGNORE INTO user_bundle_access (user_id, server_id, bundle_id) VALUES (?, ?, ?)",
		userID, serverID, req.BundleID)
	jsonOK(w, map[string]bool{"ok": true})
}

// RemoveBundle DELETE /admin/users/{id}/servers/{sid}/bundles/{bid}
func (h *UserHandler) RemoveBundle(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "id")
	if !h.canManageAdminTarget(r, userID) {
		jsonError(w, http.StatusForbidden, "not allowed to manage this account")
		return
	}
	serverID := chi.URLParam(r, "sid")
	bundleID := chi.URLParam(r, "bid")
	h.DB.Exec("DELETE FROM user_bundle_access WHERE user_id=? AND server_id=? AND bundle_id=?",
		userID, serverID, bundleID)
	jsonOK(w, map[string]bool{"ok": true})
}

func actorName(r *http.Request) string {
	if claims := claimsFrom(r); claims != nil {
		return claims.Username
	}
	return ""
}

// annotateAccount names the account in the audit log, and says when it is a
// full admin. The log would otherwise only hold its ID, or for a new one nothing.
func annotateAccount(r *http.Request, action, id, username string, fullAdmin bool, changed []string) {
	detail := map[string]any{"full_admin": fullAdmin}
	if len(changed) > 0 {
		detail["changed"] = changed
	}
	audit.Annotate(r, func(p *audit.PerRequest) {
		p.Action, p.TargetType, p.TargetID, p.TargetLabel, p.Detail = action, "user", id, username, detail
	})
}

// alert reports an admin's change to a user (who hears about it is decided by
// the notify package).
func (h *UserHandler) alert(r *http.Request, kind notify.Kind, userID, what string) {
	h.Notify.Emit(notify.Event{Kind: kind, UserID: userID, Actor: actorName(r), Note: what})
}

// alertRecipientChange sends word, before it happens, that an account which
// receives alerts is changing in a way that could divert or stop them.
func (h *UserHandler) alertRecipientChange(r *http.Request, userID string, email *string, isAdmin, isActive *bool, deleted bool) {
	if !h.Notify.Enabled() {
		return
	}
	var u struct {
		Username string `db:"username"`
		Email    string `db:"email"`
	}
	if err := h.DB.Get(&u, `SELECT u.username, u.email FROM users u
		JOIN notification_recipients r ON r.user_id = u.id WHERE u.id=?`, userID); err != nil {
		return
	}
	var what string
	var also []string
	switch {
	case deleted:
		what = "is being deleted"
	case email != nil && *email != u.Email:
		what, also = "is getting a different email address", []string{u.Email}
	case isAdmin != nil && !*isAdmin:
		what = "is losing admin rights"
	case isActive != nil && !*isActive:
		what = "is being disabled"
	default:
		return
	}
	h.Notify.SystemNow(r.Context(), notify.Event{Kind: notify.RecipientsChanged, Actor: actorName(r),
		Note: "The alert recipient " + u.Username + " " + what + "."}, also...)
}
