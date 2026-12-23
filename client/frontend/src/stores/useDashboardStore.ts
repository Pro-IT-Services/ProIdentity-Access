import { create } from 'zustand'
import type { Dashboard } from '../types'
import * as api from '../wailsbridge'
import { useAccountSetupStore } from './useAccountSetupStore'

/** Last chosen dashboard, per signed-in account. */
const SELECTED_KEY = (username: string) => `proidentity:dashboard:${username}`

interface DashboardStore {
  dashboards: Dashboard[]
  images: Record<string, string>
  servers: Record<string, string>
  version: string
  /** Shown from the copy kept on this computer; may be out of date. */
  stale: boolean
  fetchedAt: number
  /** At least one answer (or cached copy) came back since sign-in. */
  loaded: boolean
  loading: boolean
  selectedId: string | null
  username: string

  /** Ask the app for the dashboards; re-renders only when the version changed. */
  refresh: (username: string) => Promise<void>
  select: (id: string) => void
  reset: () => void
}

const EMPTY = {
  dashboards: [] as Dashboard[],
  images: {} as Record<string, string>,
  servers: {} as Record<string, string>,
  version: '',
  stale: false,
  fetchedAt: 0,
  loaded: false,
  loading: false,
  selectedId: null as string | null,
  username: '',
}

let inflight: Promise<void> | null = null

export const useDashboardStore = create<DashboardStore>((set, get) => ({
  ...EMPTY,

  refresh: (username) => {
    if (!username) return Promise.resolve()
    if (inflight) return inflight
    // Another account signed in: start over.
    if (get().username !== username) {
      let saved: string | null = null
      try { saved = localStorage.getItem(SELECTED_KEY(username)) } catch { /* ignore */ }
      set({ ...EMPTY, username, selectedId: saved })
    }
    set({ loading: true })
    inflight = (async () => {
      try {
        const r = await api.managedGetDashboards(get().version)
        if (get().username !== username) return // signed out meanwhile
        if (r.unchanged) {
          set({ stale: r.stale, fetchedAt: r.fetched_at, loaded: true })
          return
        }
        const dashboards = r.dashboards ?? []
        const selected = get().selectedId
        set({
          dashboards,
          images: r.images ?? {},
          servers: r.servers ?? {},
          version: r.version,
          stale: r.stale,
          fetchedAt: r.fetched_at,
          loaded: true,
          selectedId: dashboards.some(d => d.id === selected) ? selected : (dashboards[0]?.id ?? null),
        })
      } catch (e) {
        if (api.isSetupRequiredError(e)) useAccountSetupStore.getState().openWizard()
        // Keep what is shown; it is now possibly out of date.
        if (get().loaded) set({ stale: true })
      } finally {
        set({ loading: false })
        inflight = null
      }
    })()
    return inflight
  },

  select: (id) => {
    set({ selectedId: id })
    const u = get().username
    if (u) try { localStorage.setItem(SELECTED_KEY(u), id) } catch { /* ignore */ }
  },

  reset: () => set({ ...EMPTY }),
}))
