import { create } from 'zustand'
import type { ManagedSettings, ServerInfo, ServerStatus } from '../types'
import * as api from '../wailsbridge'

interface ManagedStore {
  settings: ManagedSettings
  servers: ServerStatus[]
  loading: boolean
  error: string | null

  // Actions
  loadSettings: () => Promise<void>
  loadServers: () => Promise<void>
  saveServerURL: (url: string) => Promise<void>
  login: (username: string, password: string, totpCode: string) => Promise<{ requireTOTP: boolean; pushAuthEnabled: boolean; pushRequestId: string }>
  loginWithPush: (username: string, password: string, pushRequestId: string) => Promise<void>
  logout: () => Promise<void>
  connectServer: (server: ServerInfo, totpCode?: string) => Promise<void>
  disconnectServer: (serverID: string) => Promise<void>
  clearError: () => void
}

export const useManagedStore = create<ManagedStore>((set, get) => ({
  settings: { server_url: '', username: '', is_admin: false, logged_in: false, vpn_name: '', totp_enabled: false },
  servers: [],
  loading: false,
  error: null,

  loadSettings: async () => {
    try {
      const settings = await api.managedGetSettings()
      set({ settings })
    } catch {
      // not critical
    }
  },

  loadServers: async () => {
    try {
      const [serverList, activeIDs] = await Promise.all([
        api.managedListServers(),
        api.managedActiveServers(),
      ])
      const activeSet = new Set(activeIDs ?? [])
      const previous = new Map(get().servers.map(ss => [ss.server.id, ss]))
      const servers: ServerStatus[] = (serverList ?? []).map(s => ({
        server: s,
        connected: activeSet.has(s.id),
        tunnelId: activeSet.has(s.id) ? (previous.get(s.id)?.tunnelId ?? null) : null,
        connecting: false,
        error: null,
      }))
      set({ servers })
    } catch {
      // Keep the list: a failed refresh doesn't mean the servers are gone, and
      // the status banner explains why it isn't updating. What's connected on
      // this device doesn't depend on the server.
      const active = await api.managedActiveServers().catch(() => null)
      if (active) {
        const activeSet = new Set(active)
        set(s => ({ servers: s.servers.map(ss => ({ ...ss, connected: activeSet.has(ss.server.id) })) }))
      }
    }
  },

  saveServerURL: async (url) => {
    set({ error: null })
    try {
      await api.managedSaveServerURL(url)
      // The service stores it normalized ("vpn.example.com" → "https://vpn.example.com").
      await get().loadSettings()
    } catch (e) {
      set({ error: String(e) })
      throw e
    }
  },

  login: async (username, password, totpCode) => {
    set({ loading: true, error: null })
    try {
      const result = await api.managedLogin(username, password, totpCode)
      if (result.require_totp) {
        set({ loading: false })
        return {
          requireTOTP: true,
          pushAuthEnabled: result.push_auth_enabled ?? false,
          pushRequestId: result.push_request_id ?? '',
        }
      }
      set(s => ({
        loading: false,
        settings: {
          ...s.settings,
          username: result.username,
          is_admin: result.is_admin,
          logged_in: true,
          totp_enabled: result.totp_enabled,
        },
      }))
      return { requireTOTP: false, pushAuthEnabled: false, pushRequestId: '' }
    } catch (e) {
      set({ loading: false, error: String(e) })
      throw e
    }
  },

  loginWithPush: async (username, password, pushRequestId) => {
    set({ loading: true, error: null })
    try {
      const result = await api.managedLoginWithPush(username, password, pushRequestId)
      set(s => ({
        loading: false,
        settings: {
          ...s.settings,
          username: result.username,
          is_admin: result.is_admin,
          logged_in: true,
          totp_enabled: result.totp_enabled,
        },
      }))
    } catch (e) {
      set({ loading: false, error: String(e) })
      throw e
    }
  },

  logout: async () => {
    set({ loading: true, error: null })
    try {
      await api.managedLogout()
      set(s => ({
        loading: false,
        servers: [],
        settings: { ...s.settings, username: '', is_admin: false, logged_in: false },
      }))
    } catch (e) {
      set({ loading: false, error: String(e) })
    }
  },

  connectServer: async (server, totpCode = '') => {
    // Mark as connecting
    set(s => ({
      servers: s.servers.map(ss =>
        ss.server.id === server.id ? { ...ss, connecting: true, error: null } : ss
      ),
    }))
    try {
      const tunnel = await api.managedConnectServer(server.id, server.name, totpCode)
      set(s => ({
        servers: s.servers.map(ss =>
          ss.server.id === server.id
            ? { ...ss, connecting: false, connected: true, tunnelId: tunnel.id }
            : ss
        ),
      }))
    } catch (e) {
      set(s => ({
        servers: s.servers.map(ss =>
          ss.server.id === server.id
            ? { ...ss, connecting: false, error: String(e) }
            : ss
        ),
      }))
      throw e
    }
  },

  disconnectServer: async (serverID) => {
    set(s => ({
      servers: s.servers.map(ss =>
        ss.server.id === serverID ? { ...ss, connecting: true, error: null } : ss
      ),
    }))
    try {
      await api.managedDisconnectServer(serverID)
      set(s => ({
        servers: s.servers.map(ss =>
          ss.server.id === serverID
            ? { ...ss, connecting: false, connected: false, tunnelId: null }
            : ss
        ),
      }))
    } catch (e) {
      set(s => ({
        servers: s.servers.map(ss =>
          ss.server.id === serverID
            ? { ...ss, connecting: false, error: String(e) }
            : ss
        ),
      }))
      throw e
    }
  },

  clearError: () => set({ error: null }),
}))
