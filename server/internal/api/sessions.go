package api

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"proidentity/internal/model"
	"proidentity/internal/session"
)

// GET /api/v1/servers — lists servers available to the authenticated user
func (s *Server) handleListUserServers(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	servers, err := s.registry.UserServers(claims.UserID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, servers)
}

// POST /api/v1/sessions
func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)

	var req struct {
		ServerID        string `json:"server_id"`
		ClientPublicKey string `json:"client_public_key"`
		TOTPCode        string `json:"totp_code"`
		PushAuthID      string `json:"push_auth_request_id"`
	}
	if err := decode(r, &req); err != nil || req.ClientPublicKey == "" {
		jsonError(w, http.StatusBadRequest, "server_id and client_public_key required")
		return
	}
	if req.ServerID == "" {
		jsonError(w, http.StatusBadRequest, "server_id required")
		return
	}
	pub, err := base64.StdEncoding.DecodeString(req.ClientPublicKey)
	if err != nil || len(pub) != 32 {
		jsonError(w, http.StatusBadRequest, "client_public_key must be a base64 WireGuard public key")
		return
	}

	if !claims.IsAdmin {
		var allowed int
		if err := s.db.Get(&allowed, `
			SELECT COUNT(*)
			FROM user_server_access usa
			JOIN wg_servers s ON s.id = usa.server_id
			WHERE usa.user_id = ? AND usa.server_id = ? AND s.is_active = 1`,
			claims.UserID, req.ServerID,
		); err != nil {
			jsonError(w, http.StatusInternalServerError, "server access check failed")
			return
		}
		if allowed == 0 {
			jsonError(w, http.StatusForbidden, "server access denied")
			return
		}
	}

	var totpEnabled bool
	var owner codeOwner
	if err := s.db.QueryRow("SELECT totp_enabled, id, email, totp_method, totp_secret FROM users WHERE id=?", claims.UserID).
		Scan(&totpEnabled, &owner.ID, &owner.Email, &owner.Method, &owner.Secret); err != nil {
		jsonError(w, http.StatusInternalServerError, "user not found")
		return
	}
	if totpEnabled {
		pushEnabled := s.pushAuthEnabled()
		key := secondFactorKey(claims.UserID)
		tooMany := func(lockedUntil time.Time) {
			w.Header().Set("Retry-After", fmt.Sprintf("%.0f", time.Until(lockedUntil).Seconds()))
			jsonError(w, http.StatusTooManyRequests, "too many failed attempts")
		}
		// Wrong codes here lock this account's 2FA attempts for a while, so
		// this endpoint is no side door for guessing codes.
		if lockedUntil, locked := loginLocked(key); locked {
			tooMany(lockedUntil)
			return
		}

		if req.TOTPCode == "" && req.PushAuthID == "" {
			jsonOK(w, map[string]any{"require_totp": true, "push_auth_enabled": pushEnabled})
			return
		}

		pc := s.pushAuthClient()
		if req.PushAuthID != "" && (pc == nil || !pushEnabled) {
			jsonError(w, http.StatusInternalServerError, "push auth not configured")
			return
		}
		// Counted before the check, so that guesses sent at the same moment
		// can't all get through, and taken back if it was right.
		attempt, lockedUntil, ok := reserveLoginAttempt(key)
		if !ok {
			tooMany(lockedUntil)
			return
		}
		if req.PushAuthID != "" {
			approved, err := verifyBoundPushAuth(pc, req.PushAuthID, claims.UserID, "session")
			if err != nil {
				notChecked(w, attempt, err, approvalNotChecked)
				return
			}
			if !approved {
				s.secondStepFailed(r, claims.UserID, key, "approval request not approved when connecting")
				jsonError(w, http.StatusUnauthorized, "push auth not approved")
				return
			}
		} else {
			right, err := s.checkCode(owner, "session", req.TOTPCode)
			if err != nil {
				notChecked(w, attempt, err, codeNotChecked)
				return
			}
			if !right {
				s.secondStepFailed(r, claims.UserID, key, "wrong 2FA code when connecting")
				jsonError(w, http.StatusUnauthorized, "invalid 2FA code")
				return
			}
		}
		releaseLoginAttempt(attempt)
	}

	meta := session.SessionMetadata{
		SourceIP:   remoteAddr(r),
		DeviceID:   r.Header.Get("X-Device-ID"),
		DeviceName: s.deviceName(r.Header.Get("X-Device-ID")),
		UserAgent:  r.UserAgent(),
	}
	sess, wgConfig, endpoints, err := s.sessions.CreateSession(claims.UserID, req.ServerID, req.ClientPublicKey, meta)
	if errors.Is(err, session.ErrTooManySessions) {
		jsonError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}

	jsonOK(w, s.sessionReply(sess, wgConfig, endpoints))
}

// sessionReply is what the app gets when a session starts.
func (s *Server) sessionReply(sess *model.Session, wgConfig string, endpoints []session.EndpointCandidate) map[string]any {
	vpnName := s.sessions.Setting("vpn_name")
	if vpnName == "" {
		vpnName = "Managed VPN"
	}
	return map[string]any{
		"session_id":  sess.ID,
		"assigned_ip": sess.AssignedIP,
		"server_id":   sess.ServerID,
		"wg_config":   wgConfig,
		"vpn_name":    vpnName,
		"endpoints":   endpoints,
		// Seconds without a keepalive after which the server ends the session.
		// Apps up to 0.7.36 ignore it.
		"session_timeout": s.sessions.SessionTimeout(),
	}
}

// POST /api/v1/sessions/{id}/keepalive
func (s *Server) handleKeepalive(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	id := chi.URLParam(r, "id")

	// The apps remove the VPN when they get a 404, so it must mean that the
	// session is gone, never that the database didn't answer.
	refuse := func(err error) {
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, session.ErrSessionNotFound) {
			jsonError(w, http.StatusNotFound, "session not found")
			return
		}
		log.Printf("warn: keepalive of session %s: %v", id, err)
		jsonError(w, http.StatusServiceUnavailable, "the session can't be checked right now")
	}

	// Verify session belongs to this user
	sess, err := s.sessions.GetSession(id)
	if err != nil {
		refuse(err)
		return
	}
	if sess.UserID != claims.UserID {
		refuse(session.ErrSessionNotFound)
		return
	}
	// A session whose user lost access to the server ends here at the latest.
	if ok, err := s.sessions.CheckAccess(sess); err != nil {
		refuse(err)
		return
	} else if !ok {
		refuse(session.ErrSessionNotFound)
		return
	}

	if err := s.sessions.Keepalive(id); err != nil {
		refuse(err)
		return
	}

	jsonOK(w, map[string]bool{"ok": true})
}

// DELETE /api/v1/sessions/{id}
func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	id := chi.URLParam(r, "id")

	// Already gone is what was asked for. Apps up to 0.7.36 repeat the request
	// for as long as the answer is an error.
	sess, err := s.sessions.GetSession(id)
	if errors.Is(err, sql.ErrNoRows) {
		jsonOK(w, map[string]bool{"ok": true})
		return
	}
	if err != nil {
		jsonError(w, http.StatusServiceUnavailable, "could not read the session")
		return
	}
	if sess.UserID != claims.UserID && !claims.IsAdmin {
		jsonError(w, http.StatusNotFound, "session not found")
		return
	}

	if err := s.sessions.Terminate(id); err != nil && !errors.Is(err, sql.ErrNoRows) {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// GET /api/v1/sessions/mine
func (s *Server) handleMySessions(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	rows, err := s.db.Queryx(`
		SELECT s.id, s.server_id, ws.name AS server_name, s.assigned_ip,
		       s.source_ip, s.device_id, s.device_name, s.user_agent,
		       s.created_at, s.last_keepalive
		FROM sessions s
		LEFT JOIN wg_servers ws ON ws.id = s.server_id
		WHERE s.user_id=?
		ORDER BY s.created_at DESC`, claims.UserID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()
	sessions := []map[string]any{}
	for rows.Next() {
		m := map[string]any{}
		rows.MapScan(m)
		for k, v := range m {
			if b, ok := v.([]byte); ok {
				m[k] = string(b)
			}
		}
		sessions = append(sessions, m)
	}
	jsonOK(w, sessions)
}

func (s *Server) deviceName(deviceID string) string {
	if deviceID == "" {
		return ""
	}
	var name string
	_ = s.db.Get(&name, "SELECT device_name FROM installations WHERE id=?", deviceID)
	return name
}
