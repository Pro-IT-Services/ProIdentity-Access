package api

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"proidentity/internal/audit"
	"proidentity/internal/auth"
)

type ctxKey string

const (
	claimsKey        = auth.ClaimsCtxKey
	permsKey  ctxKey = "perms"
)

// Authenticate is a middleware that validates the Bearer JWT and loads the
// user's effective permissions into the request context.
func (s *Server) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(hdr, "Bearer ") {
			jsonError(w, http.StatusUnauthorized, "missing token")
			return
		}
		rawToken := strings.TrimPrefix(hdr, "Bearer ")
		claims, err := auth.ParseToken(rawToken, s.cfg.Auth.JWTSecret)
		if err != nil {
			jsonError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		var current struct {
			Username     string `db:"username"`
			IsAdmin      bool   `db:"is_admin"`
			IsActive     bool   `db:"is_active"`
			TokenVersion int    `db:"token_version"`
			setupState
		}
		if err := s.db.Get(&current, "SELECT username, is_admin, is_active, token_version, must_change_password, setup_complete, totp_enabled FROM users WHERE id=?", claims.UserID); err != nil {
			// Only a missing account invalidates the token. If the database is
			// briefly unavailable, a 401 would sign every client out.
			if !errors.Is(err, sql.ErrNoRows) {
				jsonError(w, http.StatusServiceUnavailable, err.Error())
				return
			}
			jsonError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		if !current.IsActive {
			jsonError(w, http.StatusUnauthorized, "user disabled")
			return
		}
		if claims.TokenVersion != current.TokenVersion {
			jsonError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		var revoked int
		if err := s.db.Get(&revoked, "SELECT COUNT(*) FROM revoked_tokens WHERE token_hash IN (?, ?)", tokenHash(rawToken), sessionHash(claims.SessionID, rawToken)); err != nil {
			jsonError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		if revoked > 0 {
			jsonError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		if status, msg := s.checkDeviceBinding(r, claims); status != 0 {
			jsonError(w, status, msg)
			return
		}
		// An account that isn't set up yet may only set itself up.
		if n := s.setupNeedsFor(current.setupState); n.pending() && !setupRouteAllowed(r) {
			refuseUntilSetUp(w, n)
			return
		}
		claims.Username = current.Username
		claims.IsAdmin = current.IsAdmin
		perms, _ := auth.LoadUserPermissions(s.db, claims.UserID, claims.IsAdmin)
		ctx := context.WithValue(r.Context(), claimsKey, claims)
		ctx = context.WithValue(ctx, permsKey, perms)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// checkDeviceBinding enforces the device a token was issued to: without this a
// token copied off a device keeps working elsewhere, and after the device is
// revoked. Returns 0 when the request may go on. Admins can switch enforcement
// off with the device_binding setting, in case a client needs it.
func (s *Server) checkDeviceBinding(r *http.Request, claims *auth.Claims) (int, string) {
	if claims.DeviceID == "" || s.setting("device_binding") == "off" {
		return 0, ""
	}
	if r.Header.Get("X-Device-ID") != claims.DeviceID {
		return http.StatusUnauthorized, "invalid token"
	}
	var inst struct {
		UserID   *string `db:"user_id"`
		IsActive bool    `db:"is_active"`
	}
	err := s.db.Get(&inst, "SELECT user_id, is_active FROM installations WHERE id=?", claims.DeviceID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return http.StatusUnauthorized, "unknown device"
	case err != nil:
		return http.StatusServiceUnavailable, err.Error()
	case !inst.IsActive:
		return http.StatusUnauthorized, "device revoked"
	case inst.UserID == nil || *inst.UserID != claims.UserID:
		return http.StatusUnauthorized, "invalid token" // now signed in as someone else
	}
	// did is readable in the token and a request without a body decrypts nothing,
	// so the checks above don't show that the caller holds the device's key. The
	// apps never do these, and they must not be open to a copied token.
	if needsDeviceProof(r) && verifiedDeviceID(r) == "" {
		return http.StatusForbidden, "this token can't be used for that"
	}
	return 0, ""
}

func needsDeviceProof(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false // the reply is encrypted to the device
	}
	return strings.HasPrefix(r.URL.Path, "/api/v1/admin/") || strings.HasPrefix(r.URL.Path, "/api/v1/auth/passkeys")
}

// requireOwnDevice lets a request on only from one of the caller's own
// registered devices. The routes behind it hand out VPN profiles with their
// private keys. The reply is encrypted to the device in X-Device-ID, and only
// signing in on a device makes it someone's own, so a session copied from a
// browser or a disk can't read any.
//
// It goes by that header, not by the device in the token: an app that signed in
// before tokens named their device can hold such a token for 90 days, and with
// device_binding off the token's device isn't looked at.
func (s *Server) requireOwnDevice(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deviceID := r.Header.Get("X-Device-ID")
		own := 0
		if deviceID != "" {
			if err := s.db.Get(&own, "SELECT COUNT(*) FROM installations WHERE id=? AND user_id=? AND is_active=1", deviceID, claimsFrom(r).UserID); err != nil {
				jsonError(w, http.StatusServiceUnavailable, err.Error())
				return
			}
		}
		// Naming a device without holding its key must not change anything
		// either. The apps' requests that do always have an encrypted body.
		if own > 0 && r.Method != http.MethodGet && verifiedDeviceID(r) == "" {
			own = 0
		}
		if own == 0 {
			jsonError(w, http.StatusForbidden, "VPN profiles are only given to the app, on a device you are signed in on")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireAdmin rejects non-admin users.
func RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := r.Context().Value(claimsKey).(*auth.Claims)
		if !ok || !claims.IsAdmin {
			jsonError(w, http.StatusForbidden, "admin required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func claimsFrom(r *http.Request) *auth.Claims {
	c, _ := r.Context().Value(claimsKey).(*auth.Claims)
	return c
}

func permsFrom(r *http.Request) []auth.Perm {
	p, _ := r.Context().Value(permsKey).([]auth.Perm)
	return p
}

func hasPerm(r *http.Request, p auth.Perm) bool {
	for _, x := range permsFrom(r) {
		if x == p {
			return true
		}
	}
	return false
}

// RequirePerm returns a middleware that 403s if the caller lacks the named
// permission. is_admin users automatically hold every permission (loaded by
// Authenticate), so this also covers the legacy "admin" gate.
func RequirePerm(p auth.Perm) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !hasPerm(r, p) {
				jsonError(w, http.StatusForbidden, "missing permission: "+string(p))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// auditMiddleware records every authenticated mutating request (POST, PUT, PATCH, DELETE)
// to the audit log. Reads (GET, HEAD, OPTIONS) are skipped to keep noise down.
func (s *Server) auditMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only audit mutating methods.
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			next.ServeHTTP(w, r)
			return
		}

		ctx, pr := audit.WithPerRequest(r.Context())
		sw := &auditStatusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r.WithContext(ctx))

		claims := claimsFrom(r)
		entry := audit.Entry{
			Method:      r.Method,
			Path:        r.URL.Path,
			Action:      pr.Action,
			TargetType:  pr.TargetType,
			TargetID:    pr.TargetID,
			TargetLabel: pr.TargetLabel,
			StatusCode:  sw.status,
			Success:     sw.status >= 200 && sw.status < 400,
			IP:          remoteAddr(r),
			UserAgent:   r.UserAgent(),
			Detail:      pr.Detail,
		}
		if claims != nil {
			entry.ActorUserID = claims.UserID
			entry.ActorUsername = claims.Username
		}
		s.audit.Log(entry)
	})
}

type auditStatusWriter struct {
	http.ResponseWriter
	status int
}

func (w *auditStatusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}
