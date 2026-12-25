import { create } from 'zustand'
import type { TunnelInfo, StatsInfo } from '../types'
import * as api from '../wailsbridge'
import { errorText } from '../lib/errorText'
import { newestAnswer } from '../lib/newestAnswer'
import { withProfile } from '../lib/sharedProfiles'
import { t as tr } from '../i18n'

interface TunnelStore {
  tunnels: TunnelInfo[]
  stats: Record<string, StatsInfo>
  selectedId: string | null
  daemonOnline: boolean
  loading: boolean
  error: string | null

  // Actions
  setSelected: (id: string | null) => void
  refresh: () => Promise<void>
  /** Returns the new profile's ID. */
  import: (page: string, name: string, content: string, forAll: boolean) => Promise<string>
  share: (page: string, id: string) => Promise<void>
  delete: (id: string) => Promise<void>
  connect: (id: string) => Promise<void>
  disconnect: (id: string) => Promise<void>
  updateStats: (stats: StatsInfo) => void
  updateTunnel: (info: TunnelInfo) => void
  clearError: () => void
}

const list = newestAnswer()

export const useTunnelStore = create<TunnelStore>((set, get) => ({
  tunnels: [],
  stats: {},
  selectedId: null,
  daemonOnline: false,
  loading: false,
  error: null,

  setSelected: (id) => set({ selectedId: id }),

  refresh: async () => {
    set({ loading: true, error: null })
    const question = list.ask()
    try {
      const [online, tunnels] = await Promise.all([
        api.isDaemonRunning().catch(() => false),
        api.listTunnels().catch(() => []),
      ])
      if (!list.take(question)) { set({ loading: false }); return }
      set({ daemonOnline: online, tunnels, loading: false })

      // Auto-select first tunnel if nothing is selected
      const { selectedId } = get()
      if (!selectedId && tunnels.length > 0) {
        set({ selectedId: tunnels[0].id })
      }
    } catch (e) {
      set({ loading: false, error: errorText(e) })
    }
  },

  import: async (page, name, content, forAll) => {
    set({ error: null })
    try {
      const t = await api.importTunnel(page, name, content, forAll)
      if (!t || !t.id) throw new Error(tr('import.emptyResponse'))
      list.changed()
      set(s => ({
        tunnels: withProfile(s.tunnels, t),
        selectedId: t.id,
      }))
      return t.id
    } catch (e: unknown) {
      const msg = errorText(e)
      set({ error: msg })
      throw new Error(msg)
    }
  },

  share: async (page, id) => {
    const t = await api.shareTunnel(page, id)
    list.changed()
    set(s => ({
      tunnels: withProfile(s.tunnels.filter(x => x.id !== id), t),
      selectedId: s.selectedId === id ? t.id : s.selectedId,
    }))
  },

  delete: async (id) => {
    set({ error: null })
    try {
      await api.deleteTunnel(id)
      list.changed()
      set(s => {
        const tunnels = s.tunnels.filter(t => t.id !== id)
        const selectedId = s.selectedId === id
          ? (tunnels[0]?.id ?? null)
          : s.selectedId
        return { tunnels, selectedId }
      })
    } catch (e) {
      set({ error: errorText(e) })
      throw e
    }
  },

  connect: async (id) => {
    // Optimistic update
    set(s => ({
      tunnels: s.tunnels.map(t =>
        t.id === id ? { ...t, status: 'connecting' as const } : t
      ),
    }))
    try {
      await api.connectTunnel(id)
    } catch (e) {
      set(s => ({
        error: errorText(e),
        tunnels: s.tunnels.map(t =>
          t.id === id ? { ...t, status: 'error' as const, error: errorText(e) } : t
        ),
      }))
      throw e
    }
  },

  disconnect: async (id) => {
    try {
      await api.disconnectTunnel(id)
      set(s => ({
        tunnels: s.tunnels.map(t =>
          t.id === id ? { ...t, status: 'disconnected' as const } : t
        ),
      }))
    } catch (e) {
      set({ error: errorText(e) })
      throw e
    }
  },

  updateStats: (stats) => {
    set(s => ({ stats: { ...s.stats, [stats.tunnel_id]: stats } }))
  },

  updateTunnel: (info) => {
    set(s => ({
      tunnels: s.tunnels.map(t => (t.id === info.id ? info : t)),
    }))
  },

  clearError: () => set({ error: null }),
}))
