import { request } from '../api/client'

// The calls of remote/papers/api.go that the panel may use. The contents of a session or a
// recording never come here: they open only in the app.

export type Kind = 'terminal' | 'screen' | 'screen-view' | 'web' | 'desktop' | 'vnc' | 'watch'

export interface Running {
  session: string
  kind: Kind
  device: string
  /** The device that reaches it, if it has no program of ours. */
  through?: string
  username: string
  computer: string
  since: number
  watchers: string[]
  gap: boolean
}

export interface Recording {
  session: string
  kind: Kind
  device: string
  through?: string
  username: string
  computer: string
  began: number
  until: number
  size: number
  state: 'runs' | 'complete' | 'incomplete'
  seen?: number // since when there was something to see
  nothing?: string // why there never was
}

export interface LogEntry {
  id: number
  at: number
  kind: string
  username: string
  computer: string
  device: string
  through?: string
  detail: string
}

export interface Device {
  name?: string
  group?: string
  through?: string
  computer: string
  system_version: string
  address: string
  asked: number
  connected: boolean
  /** How it is connected now, as it says itself. */
  way?: 'local' | 'vpn' | 'outside'
  last_seen: number
  trouble?: string
  /** So many others have to agree to each connection. */
  critical?: number
}

export interface Rights {
  people: { username: string; name?: string; keys: number; /** On which this person confirms with the code from the phone. */ computers: number; waiting: number; phones: number; manages: boolean; recordings: boolean; alone: boolean }[]
  groups: { name: string; devices: number; rights: Right[] }[]
  /** Access for a limited time. */
  limited: { username: string; device: string; rights: string; until: number }[]
  /** Rights on one device alone. ask: whose yes each connection needs. Empty: nobody's. */
  rules: { who: string; device: string; rights: string; ask: string[] }[]
  /** Otherwise whatever gives something needs two people. */
  one_admin: boolean
  /** People may confirm with the code from the phone, without a security key. */
  codes: boolean
}

/** What everybody who manages access has to know. Nobody can switch it off. */
export interface Alert {
  id: number
  at: number
  kind: string
  username?: string
  computer?: string
  device?: string
  detail?: string
}

export interface Right {
  who: string
  use: boolean
  watch: boolean
  screen: boolean
  screen_view: boolean
  direct: boolean
  web: boolean
  desktop: boolean // also VNC
  copy_to: boolean
  copy_from: boolean
}

export interface Join {
  line: string
  windows?: string // missing at an IP address: an installer does it
  until: number
  /** As in Installer.files. */
  local_only?: boolean
}

/** One thing that has to be true before it can be switched on, or should be. */
export interface Need {
  what: string
  ok: boolean
  must: boolean
  is?: string
  do?: string
}

export interface Switch {
  state: State
  /** It is on, and this is why nothing works. */
  paused?: string
  needs: Need[]
  /** Addresses of this server that may be chosen. */
  found: string[]
  addresses: string[]
  port: number
  outside: Outside
  /** Whoever opens the page comes over the internet, or this server has only a public address. */
  internet: boolean
}

/** How it stands with computers outside the company's network. */
export interface Outside {
  on: boolean
  /** Where they find this server: what the router forwards. */
  address: string
  port: number
  /** This server's address in the local network. "": it has none. */
  to: string
  /** When one has come through for the last time. */
  last?: number
  ready: boolean
  /** What to do before the port can be opened. */
  lacks?: string
}

export interface Installer {
  id: string
  group: string
  group_name: string
  by: string
  made: number
  until: number
  computers: number
  used: number
  stopped?: boolean
  own?: boolean
  outside?: boolean
  /** While it works, and this server has the agent. */
  files?: { name: string; line: string; arguments: string; unix: string; /** Only the server's local addresses are in them: there is no permit for its domain. */ local_only?: boolean }
}

/** Hours by the computers' own clocks. From 0 to 0: at any time. */
export interface UpdateGroup {
  group: string
  name: string
  test: boolean
  from: number
  to: number
}

export interface UpdateLine {
  device: string
  name: string
  version: string
  trying?: boolean
  since: number
  back?: { Version: string; Why: string; At: number }
}

export interface Updates {
  version?: string
  trouble?: string
  state?: 'testing' | 'stopped' | 'wide'
  stopped?: string
  groups: UpdateGroup[]
  devices: UpdateLine[]
}

/** The scanner for copied files on the same machine as this server. */
export interface ScannerHere {
  state: 'none' | 'installs' | 'waits' | 'runs' | 'failed'
  why?: string
  /** That is free, in MB. */
  memory: number
  docker?: boolean
  /** In Docker root types this one. Only in the answer to installScanner. */
  line?: string
}

/** Whether the ProIdentity API key can ask phones. */
export type PhoneState = 'no-key' | 'ready' | 'rights' | 'refused' | 'away'

export type State = 'off' | 'setup' | 'confirm' | 'on'

export const remoteApi = {
  status: () => request<{ state: State; permissions?: string[] }>('GET', '/remote/status'),
  switch: (port: string) => request<Switch>('GET', `/remote/switch${port && `?port=${port}`}`),
  on: (addresses: string[], port: number, outside: boolean) => request<unknown>('POST', '/remote/switch/on', { addresses, port, outside }),
  off: () => request<unknown>('POST', '/remote/switch/off'),
  outside: (on: boolean, address: string) => request<unknown>('POST', '/remote/switch/outside', { on, address }),
  scanner: () => request<ScannerHere>('GET', '/remote/scanner'),
  installScanner: () => request<ScannerHere>('POST', '/remote/scanner'),
  installers: () => request<Installer[]>('GET', '/remote/installers'),
  newInstaller: (i: { group: string; computers: number; days: number; own: boolean; outside: boolean }) => request<Installer>('POST', '/remote/installers', i),
  stopInstaller: (id: string) => request<unknown>('POST', `/remote/installers/${id}/stop`),
  /** Saves the released file under the name that carries the rest. */
  saveInstaller: async (id: string, name: string) => {
    const res = await fetch(`/api/v1/remote/installers/${id}/windows`, { headers: { Authorization: `Bearer ${sessionStorage.getItem('wg_token') ?? ''}` } })
    if (!res.ok) throw new Error((await res.json().catch(() => null))?.error ?? `HTTP ${res.status}`)
    const url = URL.createObjectURL(await res.blob())
    const a = document.createElement('a')
    a.href = url
    a.download = name
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  },
  updates: () => request<Updates>('GET', '/remote/updates'),
  setUpdates: (s: { groups?: UpdateGroup[]; now?: boolean; go_on?: boolean }) => request<unknown>('POST', '/remote/updates', s),
  devices: () => request<{ devices: Device[]; waiting: Device[] }>('GET', '/remote/devices'),
  join: () => request<Join>('POST', '/remote/joins'),
  rights: () => request<Rights>('GET', '/remote/rights'),
  phones: () => request<{ state: PhoneState }>('GET', '/remote/phones'),
  running: () => request<Running[]>('GET', '/remote/sessions'),
  end: (session: string) => request<unknown>('POST', `/remote/sessions/${session}/end`),
  /** Those that this admin hasn't seen yet, the newest first. */
  alerts: () => request<Alert[]>('GET', '/remote/alerts'),
  seen: (newest: number) => request<unknown>('POST', '/remote/alerts/seen', newest),
  recordings: () => request<Recording[]>('GET', '/remote/recordings'),
  log: (before = 0) => request<LogEntry[]>('GET', `/remote/events?before=${before}`),
}
