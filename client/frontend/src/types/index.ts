export type TunnelStatus = 'disconnected' | 'connecting' | 'connected' | 'error'

export interface PeerInfo {
  public_key: string
  endpoint: string
  allowed_ips: string[]
  persistent_keepalive: number
}

export interface TunnelInfo {
  id: string
  name: string
  status: TunnelStatus
  addresses: string[]
  dns: string[]
  mtu: number
  listen_port: number
  private_key: string
  peers: PeerInfo[]
  error?: string
  is_managed?: boolean
}

export interface StatsInfo {
  tunnel_id: string
  rx_bytes: number
  tx_bytes: number
  last_handshake: number // Unix timestamp seconds
}

export interface DaemonStatus {
  running: boolean
  daemon_version: string
}

export interface ManagedSettings {
  server_url: string
  username: string
  is_admin: boolean
  logged_in: boolean
  vpn_name: string
  totp_enabled: boolean
  /** Server policy: may the user import their own profiles. Absent = allowed. */
  allow_personal_import?: boolean
  /** Signed in, but the account must be set up first (logged_in is false meanwhile). */
  setup_required?: boolean
}

/** Account-setup steps the server still asks for (servers that require 2FA). */
export interface SetupNeeds {
  password: boolean
  two_factor: boolean
  method: 'totp' | 'proidentity' | string
}

export interface AccountSetupState extends SetupNeeds {
  required: boolean
  email: string
  /** The app still holds the sign-in password, so the password step needn't ask for it. */
  have_sign_in_password: boolean
}

export interface TOTPSetupInfo {
  secret: string
  uri: string
  /** PNG QR code of uri, rendered by the app itself. */
  qr_data_url: string
}

export interface ProIdentityEnrollment {
  email: string
  account_created: boolean
  otpauth_url: string
  qr_data_url: string
}

export interface ManagedLoginResult {
  username: string
  is_admin: boolean
  require_totp: boolean
  totp_enabled: boolean
  push_auth_enabled?: boolean
  push_request_id?: string
  /** Why no approval request was sent. */
  push_message?: string
  /** Signed in, but the account must be set up first. */
  setup_required?: boolean
  setup?: SetupNeeds
}

export interface ServerInfo {
  id: string
  name: string
  endpoint: string
  port: number
  public_key: string
  subnet: string
  dns?: string
}

export interface ServerStatus {
  server: ServerInfo
  connected: boolean
  tunnelId: string | null
  connecting: boolean
  error: string | null
}

export interface SetupStatus {
  setup_done: boolean
  mode: string
}

// ── Dashboards (admin-built tiles, see the server's docs/dashboards-api.md) ──

export type DashboardItemKind = 'link' | 'launch' | 'heading' | 'text'

export interface DashboardItem {
  id: string
  kind: DashboardItemKind | string
  title: string
  description?: string
  url?: string
  icon?: string
  image_id?: string
  color?: string
  needs_vpn: boolean
  server_ids?: string[]
}

export interface DashboardSection {
  type: 'bundle' | 'resource' | string
  id: string
  name: string
  items: DashboardItem[] | null
}

export interface Dashboard {
  id: string
  name: string
  description?: string
  items: DashboardItem[] | null
  sections: DashboardSection[] | null
}

export interface DashboardsResult {
  dashboards: Dashboard[] | null
  images: Record<string, string> | null
  servers: Record<string, string> | null
  version: string
  /** The version the app already shows is current; nothing else is sent. */
  unchanged: boolean
  /** The server couldn't be asked: the last reply kept on this computer. */
  stale: boolean
  fetched_at: number
}

export interface DashboardOpenResult {
  opened: boolean
  needs_confirm: boolean
  target?: string
  /** The other computer the target is on, for a network share. */
  host?: string
}

/** Disable VPN on local network: the verdict for one VPN server. */
export interface LocalNetworkServer {
  local: boolean
  /** Local, and the server itself saw its public address. Without it the network may only look the same. */
  confirmed: boolean
  /** Unix milliseconds of the check. */
  checked_at: number
}

/**
 * Per VPN server that has "Disable VPN on local network" on, whether this
 * device is on its network. A server not listed is never local. `paused`:
 * a tunnel of this app is up or connecting, so nothing was checked.
 */
export interface LocalNetworkResult {
  servers: Record<string, LocalNetworkServer> | null
  checked_at: number
  paused: boolean
}
