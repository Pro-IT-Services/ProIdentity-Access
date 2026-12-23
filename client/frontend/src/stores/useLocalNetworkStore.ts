import { create } from 'zustand'
import type { LocalNetworkResult, LocalNetworkServer } from '../types'
import * as api from '../wailsbridge'

/** The busy state before acting never lasts longer than this. */
const FRESH_MAX_WAIT_MS = 3_500

interface LocalNetworkStore {
  servers: Record<string, LocalNetworkServer>
  checkedAt: number
  paused: boolean
  /** A fresh check before acting is running (show a short busy state). */
  checking: boolean

  /** Take a result pushed by the app (localnetwork.changed). */
  apply: (r: LocalNetworkResult | null | undefined) => void
  /** Last verdicts, without checking. */
  load: () => Promise<void>
  /**
   * Verdicts no older than 30 s, for acting on Connect or a tile: checks
   * again when needed, waiting at most ~3 s. Without an answer by then no
   * server counts as local.
   */
  ensureFresh: () => Promise<Record<string, LocalNetworkServer>>
  reset: () => void
}

const EMPTY = { servers: {} as Record<string, LocalNetworkServer>, checkedAt: 0, paused: false, checking: false }

export const useLocalNetworkStore = create<LocalNetworkStore>((set, get) => ({
  ...EMPTY,

  apply: (r) => {
    if (!r) return
    set({ servers: r.servers ?? {}, checkedAt: r.checked_at, paused: r.paused })
  },

  load: async () => {
    try { get().apply(await api.managedLocalNetwork(false)) } catch { /* keep what we have */ }
  },

  ensureFresh: async () => {
    set({ checking: true })
    let r: LocalNetworkResult | null = null
    try {
      const asked = api.managedLocalNetwork(true)
      r = await Promise.race([
        asked,
        new Promise<null>(resolve => setTimeout(() => resolve(null), FRESH_MAX_WAIT_MS)),
      ])
      // Too late to act on, but still good to show.
      if (!r) asked.then(late => get().apply(late)).catch(() => {})
    } catch {
      /* no answer: not local */
    }
    set({ checking: false, servers: r?.servers ?? {} })
    get().apply(r)
    return r?.servers ?? {}
  },

  reset: () => set({ ...EMPTY }),
}))

/** Whether the device is on the network of this VPN server. */
export const isLocalServer = (servers: Record<string, LocalNetworkServer>, id: string): boolean =>
  !!servers[id]?.local

/** The same, confirmed by the server: only then a tile opens without asking. */
export const isConfirmedLocal = (servers: Record<string, LocalNetworkServer>, id: string): boolean =>
  !!servers[id]?.local && !!servers[id]?.confirmed
