/**
 * Wails bridge — uses the auto-generated wailsjs bindings.
 * In dev mode (browser without Wails), all calls return mock data.
 */

import type { TunnelInfo, StatsInfo, ManagedSettings, ManagedLoginResult, ServerInfo, AccountSetupState, TOTPSetupInfo, ProIdentityEnrollment, DashboardsResult, DashboardOpenResult, LocalNetworkResult } from './types'
import { errorText } from './lib/errorText'
import { withOwnCertificate } from './lib/ownCertificate'

// Check if we're running inside Wails
const isWails = (): boolean =>
  typeof window !== 'undefined' && typeof (window as any).go !== 'undefined'

// Lazy-import the generated bindings only when inside Wails
async function App() {
  const mod = await import('../wailsjs/go/main/App')
  return mod
}

/** The OS UI language as seen by the Go side ("" outside Wails). */
export async function systemLanguage(): Promise<string> {
  if (!isWails()) return ''
  try {
    return await (await App()).SystemLanguage()
  } catch {
    return ''
  }
}

/** Override the Go side's UI language (tray menu, service errors). "" = follow the OS. */
export async function setUILanguage(lang: string): Promise<void> {
  if (!isWails()) return
  try {
    const app = await App() as { SetUILanguage?: (l: string) => Promise<void> }
    await app.SetUILanguage?.(lang)
  } catch {
    /* non-fatal */
  }
}

// --- Standard tunnel API ---

export async function isDaemonRunning(): Promise<boolean> {
  if (!isWails()) return false
  try {
    return await (await App()).IsDaemonRunning()
  } catch {
    return false
  }
}

export async function listTunnels(): Promise<TunnelInfo[]> {
  if (!isWails()) return MOCK_TUNNELS
  const result = await (await App()).ListTunnels()
  return (result as TunnelInfo[]) ?? []
}

/** Imports a profile: for all of the person's devices, or only for this one. page: see keepOnlyHere. */
export async function importTunnel(page: string, name: string, configContent: string, forAll: boolean): Promise<TunnelInfo> {
  if (!isWails()) {
    const mock: TunnelInfo = {
      id: (forAll ? 'uconf:' : '') + Math.random().toString(36).slice(2),
      name: name || 'My Tunnel',
      status: 'disconnected',
      addresses: ['10.0.0.2/24'],
      dns: ['1.1.1.1'],
      mtu: 1420,
      listen_port: 0,
      private_key: '',
      peers: [],
    }
    MOCK_TUNNELS.push(mock)
    return mock
  }
  const app = await App()
  const result = await (forAll ? app.ImportSharedTunnel(page, name, configContent) : app.ImportTunnel(name, configContent))
  return result as TunnelInfo
}

/**
 * The person wants a profile only here, and it is stored here (id). Deletes the copies of
 * it that a page (newPage) has sent to the server in vain. The error says that a copy is
 * still there, or may be, also one of another file that was tried on the page.
 */
export async function keepOnlyHere(page: string, id: string): Promise<void> {
  if (!isWails()) return
  await (await App()).KeepOnlyHere(page, id)
}

/** Puts a profile of this device on all of the person's devices. It gets a new ID. page: see keepOnlyHere. */
export async function shareTunnel(page: string, id: string): Promise<TunnelInfo> {
  if (!isWails()) {
    const t = MOCK_TUNNELS.find(t => t.id === id)!
    t.id = 'uconf:' + id
    return { ...t }
  }
  return await (await App()).ShareTunnel(page, id) as TunnelInfo
}

export async function deleteTunnel(id: string): Promise<void> {
  if (!isWails()) {
    const idx = MOCK_TUNNELS.findIndex(t => t.id === id)
    if (idx !== -1) MOCK_TUNNELS.splice(idx, 1)
    return
  }
  await (await App()).DeleteTunnel(id)
}

export async function connectTunnel(id: string): Promise<void> {
  if (!isWails()) {
    const t = MOCK_TUNNELS.find(t => t.id === id)
    if (t) t.status = 'connected'
    return
  }
  await (await App()).ConnectTunnel(id)
}

export async function disconnectTunnel(id: string): Promise<void> {
  if (!isWails()) {
    const t = MOCK_TUNNELS.find(t => t.id === id)
    if (t) t.status = 'disconnected'
    return
  }
  await (await App()).DisconnectTunnel(id)
}

export async function getStats(id: string): Promise<StatsInfo> {
  if (!isWails()) {
    return { tunnel_id: id, rx_bytes: 1234567, tx_bytes: 987654, last_handshake: Date.now() / 1000 - 30 }
  }
  return await (await App()).GetStats(id) as StatsInfo
}

// --- Managed mode API ---

export async function managedGetSettings(): Promise<ManagedSettings> {
  if (!isWails()) return { ...MOCK_MANAGED_SETTINGS } // a mock sign-in sticks
  return await (await App()).ManagedGetSettings() as ManagedSettings
}

export async function managedSaveServerURL(serverURL: string): Promise<void> {
  if (!isWails()) return
  await askingCertificate(async () => (await App()).ManagedSaveServerURL(serverURL))
}

/** For the calls with which the app meets a server: at an IP address the person may have to confirm its certificate first. */
const askingCertificate = <T,>(call: () => Promise<T>) =>
  withOwnCertificate(async (host, code) => (await App()).ManagedTrustCertificate(host, code), call)

export async function managedLogin(username: string, password: string, totpCode: string): Promise<ManagedLoginResult> {
  if (!isWails()) {
    // Mock: simulate successful login
    MOCK_MANAGED_SETTINGS.username = username
    MOCK_MANAGED_SETTINGS.logged_in = true
    return { username, is_admin: false, require_totp: false, totp_enabled: false }
  }
  return await askingCertificate(async () => (await App()).ManagedLogin(username, password, totpCode)) as ManagedLoginResult
}

export async function managedLoginWithPush(username: string, password: string, pushAuthID: string): Promise<ManagedLoginResult> {
  return await (await App()).ManagedLoginWithPush(username, password, pushAuthID) as ManagedLoginResult
}

export async function managedLogout(): Promise<void> {
  if (!isWails()) {
    MOCK_MANAGED_SETTINGS.username = ''
    MOCK_MANAGED_SETTINGS.logged_in = false
    return
  }
  await (await App()).ManagedLogout()
}

// --- Account setup (servers that require 2FA) ---

/** True when err says the account must be set up first (Go: managed.SetupRequiredError). */
export function isSetupRequiredError(err: unknown): boolean {
  return errorText(err).includes('setup_required')
}

export async function managedGetAccountSetup(): Promise<AccountSetupState> {
  return await (await App()).ManagedGetAccountSetup() as AccountSetupState
}

export async function managedSetupChangePassword(currentPassword: string, newPassword: string): Promise<void> {
  await (await App()).ManagedSetupChangePassword(currentPassword, newPassword)
}

export async function managedSetupBeginTOTP(): Promise<TOTPSetupInfo> {
  return await (await App()).ManagedSetupBeginTOTP() as TOTPSetupInfo
}

export async function managedSetupConfirmTOTP(code: string): Promise<void> {
  await (await App()).ManagedSetupConfirmTOTP(code)
}

export async function managedSetupEnrollProIdentity(): Promise<ProIdentityEnrollment> {
  return await (await App()).ManagedSetupEnrollProIdentity() as ProIdentityEnrollment
}

export async function managedSetupConfirmProIdentity(code: string): Promise<void> {
  await (await App()).ManagedSetupConfirmProIdentity(code)
}

export async function managedFinishAccountSetup(): Promise<void> {
  await (await App()).ManagedFinishAccountSetup()
}

export async function managedListServers(): Promise<ServerInfo[]> {
  if (!isWails()) return MOCK_SERVERS
  return await (await App()).ManagedListServers() as ServerInfo[]
}

export async function managedConnectServer(serverID: string, serverName: string, totpCode: string = ''): Promise<TunnelInfo> {
  if (!isWails()) {
    const mock: TunnelInfo = {
      id: 'managed-' + serverID,
      name: serverName,
      status: 'connected',
      addresses: ['10.8.0.5/32'],
      dns: ['1.1.1.1'],
      mtu: 1420,
      listen_port: 0,
      private_key: '',
      peers: [{ public_key: '', endpoint: 'vpn.example.com:51820', allowed_ips: ['0.0.0.0/0'], persistent_keepalive: 25 }],
    }
    MOCK_TUNNELS.push(mock)
    return mock
  }
  return await (await App()).ManagedConnectServer(serverID, serverName, totpCode) as TunnelInfo
}

export async function managedConnectServerPush(serverID: string, serverName: string, pushAuthID: string): Promise<TunnelInfo> {
  return await (await App()).ManagedConnectServerPush(serverID, serverName, pushAuthID) as TunnelInfo
}

export async function managedCreatePushAuth(context: string): Promise<{ request_id: string; status: string; expires_at: number }> {
  return await (await App()).ManagedCreatePushAuth(context) as any
}

export async function managedPollPushAuth(requestID: string): Promise<string> {
  return await (await App()).ManagedPollPushAuth(requestID) as string
}

export async function managedDisconnectServer(serverID: string): Promise<void> {
  if (!isWails()) {
    const idx = MOCK_TUNNELS.findIndex(t => t.id === 'managed-' + serverID)
    if (idx !== -1) MOCK_TUNNELS.splice(idx, 1)
    return
  }
  await (await App()).ManagedDisconnectServer(serverID)
}

export async function managedActiveServers(): Promise<string[]> {
  if (!isWails()) return []
  return await (await App()).ManagedActiveServers() as string[]
}

/** Whether the management server can be reached. See ManagedServerStatus. */
export interface ServerReachability {
  reachable: boolean
  host: string
  down_since: number
  http_status: number
}

export async function managedServerStatus(): Promise<ServerReachability> {
  const ok: ServerReachability = { reachable: true, host: '', down_since: 0, http_status: 0 }
  if (!isWails()) return ok
  const app = await App() as { ManagedServerStatus?: () => Promise<ServerReachability> }
  return (await app.ManagedServerStatus?.()) ?? ok
}

/** Ask for a check now; the result arrives as a server.status event. */
export async function managedCheckServerNow(): Promise<void> {
  if (!isWails()) return
  const app = await App() as { ManagedCheckServerNow?: () => Promise<void> }
  await app.ManagedCheckServerNow?.()
}

export async function managedCheckSetup(): Promise<boolean> {
  if (!isWails()) return false
  return await (await App()).ManagedCheckSetup() as boolean
}

export async function managedGetSetupStep(): Promise<string> {
  if (!isWails()) return 'mode'
  return await (await App()).ManagedGetSetupStep() as string
}

export async function managedDisconnectByTunnelID(tunnelID: string): Promise<void> {
  if (!isWails()) return
  await (await App()).ManagedDisconnectByTunnelID(tunnelID)
}

export async function managedSetMode(mode: string): Promise<void> {
  if (!isWails()) return
  await (await App()).ManagedSetMode(mode)
}

export async function managedDefaultDeviceName(): Promise<string> {
  if (!isWails()) return 'ProIdentity Desktop'
  return await (await App()).ManagedDefaultDeviceName() as string
}

export async function managedRegisterDevice(serverURL: string, deviceName: string): Promise<void> {
  if (!isWails()) return
  await askingCertificate(async () => (await App()).ManagedRegisterDevice(serverURL, deviceName))
}

export async function managedCompleteSetup(): Promise<void> {
  if (!isWails()) return
  await (await App()).ManagedCompleteSetup()
}

/** The service's client-update status (the service installs updates itself). */
export type UpdateState = {
  state: 'idle' | 'checking' | 'up_to_date' | 'available' | 'downloading' | 'installing' | 'failed' | 'system_too_old'
  supported: boolean
  current_version: string
  latest_version?: string
  mandatory?: boolean
  notes?: string
  progress?: number
  error?: string
  /** What latest_version needs if this system is too old for it: "macOS 13". */
  needs_system?: string
  /** Why this computer gets no updates although no check failed. */
  warning?: string
  /** Date of the last signed information, if it's old. Only in answers, not in events. */
  old_info?: string
}

export async function checkForUpdate(): Promise<UpdateState> {
  if (!isWails()) return { state: 'up_to_date', supported: true, current_version: '0.0.0-dev' }
  return await (await App()).CheckForUpdate() as UpdateState
}

export async function installUpdate(): Promise<void> {
  if (!isWails()) return
  await (await App()).InstallUpdate()
}

export async function snoozeUpdate(version: string): Promise<void> {
  if (!isWails()) return
  await (await App()).SnoozeUpdate(version)
}

export async function getUpdateState(): Promise<UpdateState> {
  if (!isWails()) return { state: 'idle', supported: true, current_version: '0.0.0-dev' }
  return await (await App()).UpdateState() as UpdateState
}

// --- OpenVPN API ---

export type OpenVPNProfileView = {
  id: string
  name: string
  source: 'assigned' | 'local'
  /** Password-manager search text (admin-set, else the profile name). */
  autofill_name?: string
  requires_totp: boolean
  auth_user_pass: boolean
  dev_type: 'tun' | 'tap'
  allow_custom_ip: boolean
  custom_ip?: string
  remembered_user?: string
  has_saved_password: boolean
  /** The private key needs a passphrase (known for imported profiles). */
  key_encrypted: boolean
  has_saved_passphrase: boolean
}

export type OpenVPNStatus = {
  id: string
  name: string
  status: 'disconnected' | 'connecting' | 'connected' | 'error'
  dev_type: string
  ip?: string
  rx_bytes: number
  tx_bytes: number
  error?: string
  /** Errors the UI reacts to: "key_passphrase_required" | "key_passphrase_wrong". */
  error_code?: string
  /** Server address it connects to, e.g. "203.0.113.10:1194 (UDP)". */
  remote?: string
  /** Networks this connection routes (profile + pushed by the server). */
  networks?: string[]
  /** Unix seconds when it connected, 0 when not connected. */
  connected_at?: number
}

// --- Assigned WireGuard profiles ---

/** Who has an assigned WireGuard profile up (one device at a time). */
export type WGProfileHolder = {
  name: string
  username: string
  device: string
  held_seconds: number
  /** The signed-in user (maybe on another device). */
  you: boolean
  this_device: boolean
}

export type WGProfileView = {
  /** "wgp:<id>"; also the tunnel ID while connected. */
  id: string
  name: string
  description?: string
  shared: boolean
  address?: string
  endpoint?: string
  in_use_by?: WGProfileHolder
}

export async function managedListWireGuardProfiles(): Promise<WGProfileView[]> {
  if (!isWails()) return []
  return (await (await App()).ManagedListWireGuardProfiles()) as WGProfileView[] ?? []
}

export async function managedListOpenVPNProfiles(): Promise<OpenVPNProfileView[]> {
  if (!isWails()) return []
  return (await (await App()).ManagedListOpenVPNProfiles()) as OpenVPNProfileView[] ?? []
}

export async function managedListOpenVPNSessions(): Promise<OpenVPNStatus[]> {
  if (!isWails()) return []
  return (await (await App()).ManagedListOpenVPNSessions()) as OpenVPNStatus[] ?? []
}

export async function managedConnectOpenVPN(
  id: string, source: string, username: string, password: string,
  totp: string, customIP: string, keyPassphrase: string, remember: boolean,
): Promise<OpenVPNStatus> {
  return await (await App()).ManagedConnectOpenVPN(id, source, username, password, totp, customIP, keyPassphrase, remember) as OpenVPNStatus
}

export async function managedDisconnectOpenVPN(sessionID: string): Promise<void> {
  if (!isWails()) return
  await (await App()).ManagedDisconnectOpenVPN(sessionID)
}

export async function importOpenVPNProfile(name: string, config: string, requiresTotp: boolean): Promise<OpenVPNProfileView> {
  return await (await App()).ImportOpenVPNProfile(name, config, requiresTotp) as OpenVPNProfileView
}

export async function deleteLocalOpenVPNProfile(id: string): Promise<void> {
  if (!isWails()) return
  await (await App()).DeleteLocalOpenVPNProfile(id)
}

export async function forgetOpenVPNPassword(id: string): Promise<void> {
  if (!isWails()) return
  await (await App()).ForgetOpenVPNPassword(id)
}

// Mock data for browser dev mode
const MOCK_TUNNELS: TunnelInfo[] = [
  {
    id: 'demo-1',
    name: 'Home Server',
    status: 'connected',
    addresses: ['10.0.0.2/24'],
    dns: ['1.1.1.1', '8.8.8.8'],
    mtu: 1420,
    listen_port: 0,
    private_key: '',
    peers: [
      {
        public_key: '',
        endpoint: 'vpn.example.com:51820',
        allowed_ips: ['0.0.0.0/0', '::/0'],
        persistent_keepalive: 25,
      },
    ],
  },
]

const MOCK_MANAGED_SETTINGS: ManagedSettings = {
  server_url: '',
  username: '',
  is_admin: false,
  logged_in: false,
  vpn_name: '',
  totp_enabled: false,
}

const MOCK_SERVERS: ServerInfo[] = [
  { id: 'server-1', name: 'EU West', endpoint: 'eu.vpn.example.com', port: 51820, public_key: '', subnet: '10.8.1.0/24' },
  { id: 'server-2', name: 'US East', endpoint: 'us.vpn.example.com', port: 51820, public_key: '', subnet: '10.8.2.0/24' },
]

// --- Dashboards ---

/**
 * The signed-in person's dashboards. Pass the version shown now: when it is
 * still current the reply says `unchanged` and carries nothing else. When the
 * server can't be reached the last reply kept on this computer comes back,
 * marked `stale`.
 */
export async function managedGetDashboards(knownVersion: string): Promise<DashboardsResult> {
  if (!isWails()) {
    if (knownVersion === MOCK_DASHBOARDS.version) return { ...MOCK_DASHBOARDS, dashboards: null, images: null, servers: null, unchanged: true }
    return MOCK_DASHBOARDS
  }
  return await (await App()).ManagedGetDashboards(knownVersion) as unknown as DashboardsResult
}

/**
 * Open a dashboard tile by id (the Go side looks up and re-checks its address).
 * A launcher not confirmed yet comes back with `needs_confirm` and its exact
 * target; call again with confirmed = true once the person agreed.
 */
export async function dashboardOpen(itemId: string, confirmed: boolean): Promise<DashboardOpenResult> {
  if (!isWails()) {
    const launch = itemId === 'mock-files'
    if (launch && !confirmed && !MOCK_CONFIRMED.has(itemId)) return { opened: false, needs_confirm: true, target: MOCK_SHARE, host: 'files' }
    if (confirmed) MOCK_CONFIRMED.add(itemId)
    return { opened: true, needs_confirm: false }
  }
  return await (await App()).DashboardOpen(itemId, confirmed) as DashboardOpenResult
}

const MOCK_CONFIRMED = new Set<string>()
const MOCK_SHARE = String.raw`\\files\public`
const MOCK_DASHBOARDS: DashboardsResult = {
  version: 'mock-1',
  unchanged: false,
  stale: false,
  fetched_at: 0,
  servers: { 'server-1': 'EU West', 'server-2': 'US East' },
  images: {},
  dashboards: [
    {
      id: 'd1', name: 'Company', description: 'Everyday tools',
      items: [
        { id: 'mock-intranet', kind: 'link', title: 'Intranet', description: 'News, policies and the staff directory', url: 'https://intranet.example.com', icon: 'globe', color: 'blue', needs_vpn: true, server_ids: ['server-1'] },
        { id: 'mock-mail', kind: 'link', title: 'Mail', url: 'https://mail.example.com', icon: 'mail', color: 'teal', needs_vpn: false },
        { id: 'mock-files', kind: 'launch', title: 'Shared files', description: 'Public network share', url: MOCK_SHARE, icon: 'folder', color: 'amber', needs_vpn: true, server_ids: ['server-2'] },
        { id: 'mock-h', kind: 'heading', title: 'Support', needs_vpn: false },
        { id: 'mock-note', kind: 'text', title: 'Help desk', description: 'Call 1234 or write to help@example.com, weekdays 8:00 to 17:00.', needs_vpn: false },
        { id: 'mock-help', kind: 'link', title: 'Help desk', url: 'mailto:help@example.com', icon: 'help-circle', needs_vpn: false },
      ],
      sections: [
        { type: 'bundle', id: 'b1', name: 'Finance', items: [
          { id: 'mock-erp', kind: 'link', title: 'ERP', description: 'Orders and invoices', url: 'https://erp.example.com', icon: 'bar-chart', color: 'violet', needs_vpn: true, server_ids: [] },
        ] },
      ],
    },
    { id: 'd2', name: 'IT', items: [], sections: [] },
  ],
}

// --- Disable VPN on local network ---

/**
 * Per VPN server, whether this device is on that server's own network. With
 * fresh = true a result older than 30 s is checked again first (the Go side
 * waits at most ~3 s; without a result by then no server is local). Never
 * local while a tunnel of this app is up or connecting.
 */
export async function managedLocalNetwork(fresh: boolean): Promise<LocalNetworkResult> {
  if (!isWails()) {
    // Dev mock: "EU West" is the office network and "US East" only looks like
    // it, unless a managed server is connected.
    const up = MOCK_TUNNELS.some(t => t.id.startsWith('managed-') && t.status !== 'disconnected')
    if (fresh) await new Promise(r => setTimeout(r, 600))
    const now = Date.now()
    const servers = {
      'server-1': { local: !up, confirmed: !up, checked_at: now },
      'server-2': { local: !up, confirmed: false, checked_at: now },
    }
    return { servers, checked_at: now, paused: up }
  }
  return await (await App()).ManagedLocalNetwork(fresh) as unknown as LocalNetworkResult
}
