import { create } from 'zustand'
import * as api from '../wailsbridge'
import type { ServerReachability } from '../wailsbridge'

interface ServerStatusStore {
  status: ServerReachability
  /** Reads the current state. Events only report changes, so this covers an outage from before the UI loaded. */
  load: () => Promise<void>
  /** Applies a server.status event. Returns true when the server just came back. */
  apply: (next: ServerReachability) => boolean
}

export const useServerStatusStore = create<ServerStatusStore>((set, get) => ({
  status: { reachable: true, host: '', down_since: 0, http_status: 0 },

  load: async () => {
    try {
      set({ status: await api.managedServerStatus() })
    } catch { /* keep the last known state */ }
  },

  apply: (next) => {
    const wasDown = !get().status.reachable
    set({ status: next })
    return wasDown && next.reachable
  },
}))
