package api

import (
	"database/sql"
	"embed"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"proidentity"
	"proidentity/internal/api/admin"
	"proidentity/internal/audit"
	"proidentity/internal/auth"
	"proidentity/internal/config"
	"proidentity/internal/notify"
	"proidentity/internal/pushauth"
	"proidentity/internal/remotehook"
	"proidentity/internal/requestip"
	"proidentity/internal/session"
	"proidentity/internal/storagekey"
	"proidentity/internal/wireguard"
)

//go:embed ui/dist
var uiFS embed.FS

// Server is the HTTP API server.
type Server struct {
	notify   *notify.Service
	cfg      *config.Config
	db       *sqlx.DB
	sessions *session.Manager
	registry *wireguard.Registry
	wa       *webauthn.WebAuthn
	audit    *audit.Recorder
	// key encrypts the secrets in the database.
	key    *storagekey.Key
	remote remotehook.Hook
	router *chi.Mux
	// cloud is only for tests, see proIdentity. checking: one asks at a time how ProIdentity takes requests.
	cloud    *pushauth.Cloud
	checking sync.Mutex
}

func NewServer(cfg *config.Config, db *sqlx.DB, sessions *session.Manager, registry *wireguard.Registry, wa *webauthn.WebAuthn, key *storagekey.Key, remote remotehook.Hook) *Server {
	s := &Server{cfg: cfg, db: db, sessions: sessions, registry: registry, wa: wa, audit: audit.New(db), key: key, remote: remote}
	if db != nil {
		s.notify = notify.New(db, s.setting, func() notify.Sender {
			// A nil *Client must not become a non-nil Sender.
			if c := s.pushAuthClient(); c != nil {
				return c
			}
			return nil
		})
	}
	if sessions != nil {
		sessions.OnEvent = s.vpnEvent
	}
	s.router = s.buildRouter()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.router.ServeHTTP(w, r)
}

func (s *Server) buildRouter() *chi.Mux {
	r := chi.NewRouter()
	r.Use(realIPMiddleware)
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(securityHeaders)
	r.Use(s.corsMiddleware)

	// API v1
	r.Route("/api/v1", func(r chi.Router) {
		open := r
		// Registration is always plaintext (key exchange hasn't happened yet)
		r.With(rateLimit(10, time.Minute)).Post("/register", s.handleRegister)
		updates := newClientUpdates(clientUpdateFS)
		r.Get("/client-updates/{platform}/latest", updates.manifest)
		r.Get("/client-updates/{platform}/{file}", updates.download)

		// Public routes — decrypt if device-encrypted, but no auth required
		r.Group(func(r chi.Router) {
			r.Use(s.deviceMiddleware)
			r.Get("/info", s.handleInfo)
			r.With(rateLimit(20, time.Minute)).Post("/auth/login", s.handleLogin)
			r.Get("/auth/push-status/{id}", s.handlePushAuthPollPublic)
			r.With(rateLimit(20, time.Minute)).Post("/auth/passkey/login/begin", s.handlePasskeyLoginBegin)
			r.With(rateLimit(20, time.Minute)).Post("/auth/passkey/login/finish", s.handlePasskeyLoginFinish)
		})

		// Authenticated
		r.Group(func(r chi.Router) {
			r.Use(s.Authenticate)
			r.Use(s.deviceMiddleware)
			r.Use(s.auditMiddleware)

			r.Get("/auth/me", s.handleMe)
			r.Post("/auth/logout", s.handleLogout)
			r.Get("/auth/permissions", s.handlePermCatalog)
			r.Post("/auth/change-password", s.handleChangePassword)
			r.Post("/auth/totp/setup", s.handleTOTPSetup)
			r.Post("/auth/totp/confirm", s.handleTOTPConfirm)
			r.With(rateLimit(10, time.Minute)).Post("/auth/totp/disable", s.handleTOTPDisable)
			r.Get("/auth/setup", s.handleSetupStatus)
			r.With(rateLimit(5, time.Minute)).Post("/auth/proidentity/enroll", s.handleProIdentityEnroll)
			r.With(rateLimit(10, time.Minute)).Post("/auth/proidentity/confirm", s.handleProIdentityConfirm)
			r.Post("/auth/passkey/register/begin", s.handlePasskeyRegisterBegin)
			r.Post("/auth/passkey/register/finish", s.handlePasskeyRegisterFinish)
			r.Get("/auth/passkeys", s.handleListPasskeys)
			r.Delete("/auth/passkeys/{id}", s.handleDeletePasskey)

			// Servers available to the current user
			r.Get("/servers", s.handleListUserServers)
			r.Get("/local-network", s.handleLocalNetwork)

			// Dashboards assigned to the current user (empty: the apps show none)
			r.Get("/dashboards", s.handleMyDashboards)

			// User config storage (encrypted WireGuard configs). The key and the
			// content together are the profile, so both go to own devices only.
			r.With(s.requireOwnDevice).Get("/user/config-key", s.handleGetConfigKey)
			r.Get("/user/configs", s.handleListUserConfigs)
			r.With(rateLimit(30, time.Minute)).Post("/user/configs", s.handleUploadUserConfig)
			r.With(s.requireOwnDevice).Get("/user/configs/{id}", s.handleDownloadUserConfig)
			r.Delete("/user/configs/{id}", s.handleDeleteUserConfig)

			// Push auth (ProIdentity Cloud)
			r.Post("/auth/push", s.handlePushAuthCreate)
			r.Get("/auth/push/{id}", s.handlePushAuthPoll)

			// Sessions
			r.With(rateLimit(60, time.Minute)).Post("/sessions", s.handleCreateSession)
			r.Get("/sessions/mine", s.handleMySessions)
			r.Post("/sessions/{id}/keepalive", s.handleKeepalive)
			r.Delete("/sessions/{id}", s.handleDeleteSession)

			// Installations (user)
			r.Get("/installations/mine", s.handleListMyInstallations)

			// OpenVPN profiles assigned to the current user
			r.Get("/openvpn/profiles", s.handleListOpenVPNProfiles)
			r.With(s.requireOwnDevice).Get("/openvpn/profiles/{id}/config", s.handleDownloadOpenVPNProfile)

			// WireGuard profiles assigned to the current user (one device at a time)
			r.Get("/wireguard/profiles", s.handleListWGProfiles)
			r.With(s.requireOwnDevice).Post("/wireguard/profiles/{id}/claim", s.handleClaimWGProfile)
			r.Post("/wireguard/profiles/{id}/heartbeat", s.handleHeartbeatWGProfile)
			r.Post("/wireguard/profiles/{id}/release", s.handleReleaseWGProfile)

			// Admin endpoints — gated per-resource by named permissions.
			// is_admin users implicitly hold every permission (loaded by Authenticate),
			// so existing admin behavior is preserved.

			// Users + their reach + direct server access
			uh := &admin.UserHandler{
				DB:          s.db,
				Notify:      s.notify,
				Confirm:     s.confirmAdmin,
				PushAccount: func(id string) { s.syncPushUsers(id) },
				EndSessions: func(userID string) { _ = s.sessions.TerminateUserSessions(userID) },
				EndServerSessions: func(userID, serverID string) {
					_ = s.sessions.TerminateUserServerSessions(userID, serverID)
				},
			}
			ih := &admin.InstallationHandler{
				DB:                s.db,
				EndDeviceSessions: func(deviceID string) { _ = s.sessions.TerminateDeviceSessions(deviceID) },
			}
			r.With(RequirePerm(auth.PermUsersManage), s.resyncSessions).Group(func(r chi.Router) {
				r.Get("/admin/users", uh.List)
				r.Post("/admin/users", uh.Create)
				r.Get("/admin/users/{id}", uh.Get)
				r.Put("/admin/users/{id}", uh.Update)
				r.Delete("/admin/users/{id}", uh.Delete)
				r.Get("/admin/users/{id}/passkeys", uh.ListPasskeys)
				r.Delete("/admin/users/{id}/passkeys/{pid}", uh.RemovePasskey)
				r.Get("/admin/users/{id}/groups", uh.ListGroups)
				r.Post("/admin/users/{id}/groups", uh.AddGroup)
				r.Delete("/admin/users/{id}/groups/{gid}", uh.RemoveGroup)
				r.Get("/admin/users/{id}/reach", uh.Reach)
				r.Get("/admin/users/{id}/servers", uh.ListServers)
				r.Post("/admin/users/{id}/servers", uh.AddServer)
				r.Delete("/admin/users/{id}/servers/{sid}", uh.RemoveServer)
				r.Get("/admin/users/{id}/servers/{sid}/bundles", uh.ListBundles)
				r.Post("/admin/users/{id}/servers/{sid}/bundles", uh.AddBundle)
				r.Delete("/admin/users/{id}/servers/{sid}/bundles/{bid}", uh.RemoveBundle)
				r.Get("/admin/installations", ih.List)
				r.Delete("/admin/installations/{id}", ih.Delete)
				r.Get("/admin/user-configs", s.handleAdminListUserConfigs)
				r.Delete("/admin/user-configs/{id}", s.handleAdminDeleteUserConfig)
			})

			// Roles (admin permissions)
			gh := &admin.GroupHandler{DB: s.db}
			r.With(RequirePerm(auth.PermRolesManage), s.resyncSessions).Group(func(r chi.Router) {
				r.Get("/admin/groups", gh.List)
				r.Post("/admin/groups", gh.Create)
				r.Get("/admin/groups/{id}", gh.Get)
				r.Put("/admin/groups/{id}", gh.Update)
				r.Delete("/admin/groups/{id}", gh.Delete)
				r.Put("/admin/groups/{id}/permissions", gh.UpdatePermissions)
				// Legacy role-as-access endpoints kept for backward compat — also gated here.
				r.Get("/admin/groups/{id}/access", gh.ListAccess)
				r.Post("/admin/groups/{id}/access", gh.AddAccess)
				r.Delete("/admin/groups/{id}/access/{rgid}", gh.RemoveAccess)
			})

			// Resources + bundles
			rh := &admin.ResourceHandler{DB: s.db}
			rgh := &admin.ResourceGroupHandler{DB: s.db}
			r.With(RequirePerm(auth.PermResourcesManage), s.resyncSessions).Group(func(r chi.Router) {
				r.Get("/admin/resources", rh.List)
				r.Post("/admin/resources", rh.Create)
				r.Get("/admin/resources/{id}", rh.Get)
				r.Put("/admin/resources/{id}", rh.Update)
				r.Delete("/admin/resources/{id}", rh.Delete)

				r.Get("/admin/resource-groups", rgh.List)
				r.Post("/admin/resource-groups", rgh.Create)
				r.Get("/admin/resource-groups/{id}", rgh.Get)
				r.Put("/admin/resource-groups/{id}", rgh.Update)
				r.Delete("/admin/resource-groups/{id}", rgh.Delete)
				r.Post("/admin/resource-groups/{id}/resources", rgh.AddMember)
				r.Delete("/admin/resource-groups/{id}/resources/{rid}", rgh.RemoveMember)
				r.Get("/admin/resource-groups/{id}/servers", rgh.ListServers)
				r.Post("/admin/resource-groups/{id}/servers", rgh.AttachServer)
				r.Delete("/admin/resource-groups/{id}/servers/{sid}", rgh.DetachServer)
			})

			// WireGuard servers
			svh := &admin.ServerHandler{Registry: s.registry, DB: s.db}
			r.With(RequirePerm(auth.PermServersManage), s.resyncSessions).Group(func(r chi.Router) {
				r.Get("/admin/servers", svh.List)
				r.Post("/admin/servers", svh.Create)
				r.Get("/admin/servers/{id}", svh.Get)
				r.Put("/admin/servers/{id}", svh.Update)
				r.Delete("/admin/servers/{id}", svh.Delete)
				r.Get("/admin/servers/{id}/groups", svh.ListGroups)
				r.Post("/admin/servers/{id}/groups", svh.AddGroup)
				r.Delete("/admin/servers/{id}/groups/{gid}", svh.RemoveGroup)
				r.Get("/admin/servers/{id}/users", svh.ListUsers)
				r.Post("/admin/servers/{id}/users", svh.AddUser)
				r.Delete("/admin/servers/{id}/users/{uid}", svh.RemoveUser)
				r.Get("/admin/servers/{id}/bundles", svh.ListBundles)
				r.Post("/admin/servers/{id}/bundles", svh.AddBundle)
				r.Delete("/admin/servers/{id}/bundles/{bid}", svh.RemoveBundle)
				r.Get("/admin/servers/{id}/local-network", svh.GetLocalNetwork)
				r.Put("/admin/servers/{id}/local-network", svh.SetLocalNetwork)
			})

			// OpenVPN profiles + per-user assignments
			r.With(RequirePerm(auth.PermOpenVPNManage)).Group(func(r chi.Router) {
				r.Get("/admin/openvpn/profiles", s.handleAdminListOpenVPNProfiles)
				r.Post("/admin/openvpn/profiles", s.handleAdminCreateOpenVPNProfile)
				r.Put("/admin/openvpn/profiles/{id}", s.handleAdminUpdateOpenVPNProfile)
				r.Post("/admin/openvpn/profiles/{id}/config", s.handleAdminReadOpenVPNConfig)
				r.Delete("/admin/openvpn/profiles/{id}", s.handleAdminDeleteOpenVPNProfile)
				r.Get("/admin/openvpn/profiles/{id}/assignments", s.handleAdminListOpenVPNAssignments)
				r.Post("/admin/openvpn/profiles/{id}/assignments", s.handleAdminAssignOpenVPN)
				r.Delete("/admin/openvpn/profiles/{id}/assignments/{userId}", s.handleAdminUnassignOpenVPN)
			})

			// Reports (System > Reports): downloads, POST so the audit log records them.
			reports := &admin.ReportHandler{DB: s.db}
			r.With(RequirePerm(auth.PermUsersManage)).Post("/admin/reports/access", reports.Access)
			r.With(RequirePerm(auth.PermSessionsManage)).Post("/admin/reports/connections", reports.Connections)

			// WireGuard profiles + assignments (single user, or shared)
			r.With(RequirePerm(auth.PermWGProfilesManage)).Group(func(r chi.Router) {
				r.Get("/admin/wireguard/profiles", s.handleAdminListWGProfiles)
				r.Post("/admin/wireguard/profiles", s.handleAdminCreateWGProfile)
				r.Put("/admin/wireguard/profiles/{id}", s.handleAdminUpdateWGProfile)
				r.Post("/admin/wireguard/profiles/{id}/config", s.handleAdminReadWGConfig)
				r.Delete("/admin/wireguard/profiles/{id}", s.handleAdminDeleteWGProfile)
				r.Delete("/admin/wireguard/profiles/{id}/holder", s.handleAdminReleaseWGProfile)
				r.Get("/admin/wireguard/profiles/{id}/assignments", s.handleAdminListWGAssignments)
				r.Post("/admin/wireguard/profiles/{id}/assignments", s.handleAdminAssignWG)
				r.Delete("/admin/wireguard/profiles/{id}/assignments/{userId}", s.handleAdminUnassignWG)
			})

			// Dashboards for the apps, and tiles of resources and bundles
			r.With(RequirePerm(auth.PermDashboardsManage)).Group(func(r chi.Router) {
				dh := &admin.DashboardHandler{DB: s.db, Confirm: s.confirmAdmin}
				r.Get("/admin/dashboards", dh.List)
				r.Post("/admin/dashboards", dh.Create)
				r.Get("/admin/dashboards/options", dh.Options)
				r.With(RequirePerm(auth.PermUsersManage)).Get("/admin/dashboards/preview", dh.Preview)
				r.Put("/admin/dashboards/{id}", dh.Update)
				r.Delete("/admin/dashboards/{id}", dh.Delete)
				r.Put("/admin/dashboards/{id}/assignments", dh.SetAssignments)
				r.Get("/admin/dashboard-items", dh.ListItems)
				r.Post("/admin/dashboard-items", dh.CreateItem)
				r.Put("/admin/dashboard-items/order", dh.Reorder)
				r.Put("/admin/dashboard-items/{id}", dh.UpdateItem)
				r.Delete("/admin/dashboard-items/{id}", dh.DeleteItem)
				r.With(rateLimit(30, time.Minute)).Post("/admin/dashboard-images", dh.UploadImage)
			})

			// Sessions (live + terminate)
			r.With(RequirePerm(auth.PermSessionsManage)).Group(func(r chi.Router) {
				sh := &admin.SessionHandler{DB: s.db}
				r.Get("/admin/sessions", sh.List)
				r.Get("/admin/vpn-events", (&admin.VPNEventHandler{DB: s.db}).List)
				r.Delete("/admin/sessions/{id}", func(w http.ResponseWriter, r *http.Request) {
					id := chi.URLParam(r, "id")
					if err := s.sessions.Terminate(id); err != nil {
						jsonError(w, 500, err.Error())
						return
					}
					jsonOK(w, map[string]bool{"ok": true})
				})
			})

			// Visibility-only endpoints
			r.With(RequirePerm(auth.PermDiagnosticsRead)).Get("/admin/diagnostics",
				(&admin.DiagnosticsHandler{DB: s.db, Registry: s.registry}).List)
			r.With(RequirePerm(auth.PermAuditRead)).Get("/admin/audit",
				(&admin.AuditHandler{DB: s.db}).List)
			r.With(RequirePerm(auth.PermDenialsRead)).Get("/admin/denials",
				(&admin.DenialHandler{DB: s.db}).List)
			r.With(RequirePerm(auth.PermTrafficRead)).Group(func(r chi.Router) {
				th := &admin.TrafficHandler{DB: s.db}
				r.Get("/admin/traffic/top", th.Top)
				r.Get("/admin/traffic/summary", th.Summary)
			})
			r.With(RequirePerm(auth.PermTopologyRead)).Get("/admin/topology",
				(&admin.TopologyHandler{DB: s.db}).Get)

			// Alerts to admins: full admins only (see notifications_admin.go).
			r.With(RequireAdmin).Group(func(r chi.Router) {
				r.Get("/admin/notifications", s.handleAdminNotifications)
				r.Put("/admin/notifications/recipients", s.handleAdminSetRecipients)
				r.Put("/admin/notifications/monitoring", s.handleAdminSetMonitoring)
				r.Put("/admin/users/{id}/monitoring", s.handleAdminSetMonitoring)
				r.With(rateLimit(5, time.Minute)).Post("/admin/notifications/test", s.handleAdminTestNotification)
			})

			// Which release this is. Not in the public /info: it would tell strangers
			// which servers are out of date.
			r.With(RequireAdmin).Get("/admin/version", func(w http.ResponseWriter, r *http.Request) {
				jsonOK(w, map[string]string{"version": proidentity.Version, "date": proidentity.Date})
			})

			// How an admin confirms a protected change. Open to any signed-in
			// account: it only ever asks about, and asks, the caller.
			r.Get("/admin/confirm", s.handleConfirmMethods)
			r.With(rateLimit(10, time.Minute)).Post("/admin/confirm/push", s.handleConfirmPush)

			// System settings
			r.With(RequirePerm(auth.PermSystemSettings)).Group(func(r chi.Router) {
				sth := &admin.SettingsHandler{DB: s.db, Key: s.key, Notify: s.notify, Confirm: s.confirmAdmin, PushTurnedOn: func() {
					select { // another key, so how is it used?
					case s.proIdentity().Changed <- struct{}{}:
					default:
					}
					s.syncPushUsers()
				}}
				r.With(RequireAdmin).Get("/admin/push-sync", s.handlePushSyncStatus)
				// Contacts ProIdentity for many people: full admins only, like the push settings.
				r.With(RequireAdmin, rateLimit(5, time.Minute)).Post("/admin/push-sync", s.handlePushSync)
				r.With(rateLimit(20, time.Minute)).Get("/admin/settings/proidentity", s.handleTestProIdentity)
				r.With(rateLimit(10, time.Minute)).Post("/admin/settings/proidentity/test", s.handleTestProIdentity)
				r.With(RequireAdmin, rateLimit(5, time.Minute)).Post("/admin/settings/proidentity/signing-key", s.handleNewSigningKey)
				r.Get("/admin/settings", sth.List)
				r.Put("/admin/settings", sth.Update)
			})

			s.remote.Routes(open, r, remoteCaller)
		})
	})

	// Serve the React Web UI (embedded) with SPA fallback
	uiSub, err := fs.Sub(uiFS, "ui/dist")
	if err == nil {
		fileServer := http.FileServer(http.FS(uiSub))
		r.Get("/*", func(w http.ResponseWriter, r *http.Request) {
			// Try to open the file; if it doesn't exist serve index.html (SPA)
			path := strings.TrimPrefix(r.URL.Path, "/")
			f, err := uiSub.Open(path)
			if err == nil {
				f.Close()
				fileServer.ServeHTTP(w, r)
				return
			}
			// Unknown path — serve index.html directly so React Router handles it
			data, err := fs.ReadFile(uiSub, "index.html")
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			w.Write(data)
		})
	}

	return r
}

func remoteCaller(r *http.Request) remotehook.Caller {
	c := claimsFrom(r)
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return remotehook.Caller{Person: c.UserID, Username: c.Username, Admin: c.IsAdmin, TokenVersion: c.TokenVersion,
		Session: sessionHash(c.SessionID, raw), Until: c.ExpiresAt.Unix(), SignedInOn: c.DeviceID, Installation: verifiedDeviceID(r)}
}

// resyncSessions re-applies every live session's access after an admin change
// to users, roles, resources, bundles or servers. Revoking a grant then takes
// effect on connected clients at once: their firewall rules shrink to what is
// still granted, and sessions on servers they lost are ended.
func (s *Server) resyncSessions(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.sessions.ResyncAll()
		}
	})
}

var untrustedProxyWarning sync.Once

func realIPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Behind a proxy the server isn't told to trust, every client looks like
		// the proxy: they all share one rate limit and appear so in the logs.
		if r.Header.Get("X-Forwarded-For") != "" && !requestip.TrustedForwarder(requestip.PeerHost(r.RemoteAddr)) {
			untrustedProxyWarning.Do(func() {
				log.Printf("WARNING: proxy headers received from %s, which is not trusted, so they are ignored. If this is your reverse proxy, set PROIDENTITY_TRUSTED_PROXIES (or PROIDENTITY_TRUST_LOOPBACK_PROXY=1 for one on this machine).", requestip.PeerHost(r.RemoteAddr))
			})
		}
		if ip := requestip.ClientIP(r); ip != "" {
			r.RemoteAddr = ip
		}
		next.ServeHTTP(w, r)
	})
}

// handleInfo returns public server metadata (no auth required).
func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	vpnName := s.setting("vpn_name")
	if vpnName == "" {
		vpnName = "Managed VPN"
	}
	jsonOK(w, map[string]any{
		"vpn_name":              vpnName,
		"push_auth_enabled":     s.pushAuthEnabled(),
		"allow_personal_import": s.personalImportAllowed(),
	})
}

// personalImportAllowed: personal imports are allowed unless an admin
// explicitly turned them off.
func (s *Server) personalImportAllowed() bool {
	return s.setting("allow_personal_import") != "false"
}

// setting reads a value from the settings table. For the ones that are secrets,
// see secretSetting.
func (s *Server) setting(key string) string {
	var val string
	s.db.Get(&val, "SELECT `value` FROM settings WHERE `key`=?", key)
	return val
}

// secretSetting reads a setting that is stored encrypted, "" when it isn't set. A
// value that can't be opened is an error and never "not set".
func (s *Server) secretSetting(name string) (string, error) {
	var stored string
	err := s.db.Get(&stored, "SELECT `value` FROM settings WHERE `key`=?", name)
	if errors.Is(err, sql.ErrNoRows) || err == nil && stored == "" {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	plain, err := s.key.Open(storagekey.Setting, name, stored)
	return string(plain), err
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && s.isAllowedOrigin(origin, r.Host) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Device-ID")
		}
		if r.Method == http.MethodOptions {
			if origin != "" && !s.isAllowedOrigin(origin, r.Host) {
				w.WriteHeader(http.StatusForbidden)
			} else {
				w.WriteHeader(http.StatusNoContent)
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		// Scripts only from this origin (no inline), images only from here or
		// data: URLs (the locally drawn TOTP QR code), API calls only to here.
		// Styles allow inline attributes (React Flow).
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; "+
			"style-src 'self' 'unsafe-inline'; font-src 'self'; "+
			"img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; "+
			"form-action 'self'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAllowedOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, host) {
		return true
	}
	for _, allowed := range s.cfg.Server.CORSOrigins {
		if strings.EqualFold(strings.TrimRight(origin, "/"), strings.TrimRight(allowed, "/")) {
			return true
		}
	}
	return false
}

func newUUID() string {
	return uuid.New().String()
}
