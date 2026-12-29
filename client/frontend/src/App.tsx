import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useTunnelStore } from './stores/useTunnelStore'
import { useManagedStore } from './stores/useManagedStore'
import { useSetupStore } from './stores/useSetupStore'
import { useTrafficHistory } from './stores/useTrafficHistory'
import { useUpdateStore } from './stores/useUpdateStore'
import { useServerStatusStore } from './stores/useServerStatusStore'
import { useOpenVPNStore, openvpnAsTunnel, isOpenVPNTunnel, isLive, OVPN_PREFIX, ovpnErrorText } from './stores/useOpenVPNStore'
import { Topbar } from './components/Topbar'
import { MissionControl } from './components/mission/MissionControl'
import { ConnectionsList } from './components/ConnectionsList'
import { ActiveConnections } from './components/ActiveConnections'
import { ServerStatusBanner } from './components/ServerStatusBanner'
import { ConfigDisclosure } from './components/ConfigDisclosure'
import { ImportSheet } from './components/ImportSheet'
import { LoginSheet } from './components/LoginSheet'
import { SettingsSheet } from './components/SettingsSheet'
import { UpdatePrompt } from './components/UpdatePrompt'
import { TotpPromptSheet } from './components/TotpPromptSheet'
import { DashboardView } from './components/dashboard/DashboardView'
import { useDashboardStore } from './stores/useDashboardStore'
import { useLocalNetworkStore, isLocalServer } from './stores/useLocalNetworkStore'
import { LocalNetworkDialog, LocalNetworkChecking } from './components/LocalNetworkDialog'
import { Sheet } from './components/ui/Sheet'
import SetupWizard from './components/SetupWizard'
import AccountSetupWizard from './components/AccountSetupWizard'
import { useAccountSetupStore } from './stores/useAccountSetupStore'
import ErrorBoundary from './components/ErrorBoundary'
import { ToastContainer, toast, toastFailure } from './components/ui/Toast'
import { useRemote } from '@remote'
import { t } from './i18n'
import { errorText } from './lib/errorText'
import { tellHere } from './lib/sharedProfiles'
import { askPhone, signInEnded, type PushState } from './lib/pushApproval'
import { isMac } from './lib/platform'
import {
  getUpdateState,
  isSetupRequiredError,
  managedCheckServerNow,
  managedConnectServerPush,
  managedCreatePushAuth,
  managedDisconnectByTunnelID,
  managedDisconnectOpenVPN,
  managedLocalNetwork,
  managedPollPushAuth,
} from './wailsbridge'
import type { LocalNetworkResult, ServerInfo, ServerStatus, StatsInfo, TunnelInfo } from './types'
import type { OpenVPNStatus, UpdateState, ServerReachability } from './wailsbridge'
import { WindowSetAlwaysOnTop, WindowShow, WindowUnminimise } from '../wailsjs/runtime/runtime'

const LAST_SERVER_KEY = 'proidentity:lastServerId'
// Longer than the slowest connect the app itself allows: a session request, up
// to 40 s to tell whether a dead tunnel is in the way and one more request
// (reachServer in app_sleep.go), then up to 25 s trying the server's addresses
// (connectCandidatesTimeout in app.go). Giving up sooner would report "not connected" while the tunnel is
// still coming up behind the message.
const CONNECT_TIMEOUT_MS = 100_000
// Dashboards: refresh every few minutes while shown, rarely otherwise (to
// notice one being assigned), and on window focus at most this often.
const DASH_REFRESH_VISIBLE_MS = 3 * 60_000
const DASH_REFRESH_HIDDEN_MS = 15 * 60_000
const DASH_FOCUS_MIN_GAP_MS = 20_000

/** Rejects with a "Connect: timed out" error if p takes longer than ms. */
function withConnectTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return Promise.race([
    p,
    new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error(t('app.connectTimedOut', { seconds: ms / 1000 }))), ms),
    ),
  ])
}

/**
 * Build a TunnelInfo-shaped placeholder from a managed server. Used so the
 * Mission Control orb can show "connecting to TESTER" or "TESTER (last)" even
 * before/after a real tunnel exists.
 *
 * The synthesized id has a `__synth_` prefix so callers can detect it and
 * route the action through connectServer instead of connectTunnel.
 */
function synthFromServer(srv: ServerInfo, status: TunnelInfo['status']): TunnelInfo {
  return {
    id: `__synth_${srv.id}`,
    name: srv.name,
    status,
    addresses: [],
    dns: srv.dns ? [srv.dns] : [],
    mtu: 0,
    listen_port: 0,
    private_key: '',
    peers: [{
      public_key: '',
      endpoint: `${srv.endpoint}:${srv.port}`,
      allowed_ips: [],
      persistent_keepalive: 0,
    }],
    is_managed: true,
  }
}

function isSynth(t: TunnelInfo | null): boolean {
  return !!t && t.id.startsWith('__synth_')
}

export default function App() {
  const { tunnels, refresh, updateStats, updateTunnel, selectedId, setSelected, connect, disconnect } = useTunnelStore()
  const { servers, loadSettings, loadServers, connectServer, settings, logout } = useManagedStore()
  const { setupDone, checkSetup } = useSetupStore()
  const accountSetupOpen = useAccountSetupStore(s => s.open)
  const pushSample = useTrafficHistory(s => s.pushSample)
  const resetHistory = useTrafficHistory(s => s.reset)
  const ovpnSessions = useOpenVPNStore(s => s.sessions)
  const applyServerStatus = useServerStatusStore(s => s.apply)

  const [showImport, setShowImport]       = useState(false)
  const [showConns, setShowConns]         = useState(false)
  const [showConfig, setShowConfig]       = useState(false)
  const [showLogin, setShowLogin]         = useState(false)
  const [showSettings, setShowSettings]   = useState(false)
  const [setupChecked, setSetupChecked]   = useState(false)
  const [wizardFromSettings, setWizardFromSettings] = useState(false)
  const [showDashboard, setShowDashboard] = useState(false)
  const hasDashboards = useDashboardStore(s => s.dashboards.length > 0)
  const [showRemote, setShowRemote] = useState(false)
  const remote = useRemote(settings.logged_in ? settings.username : '')

  // TOTP prompt for connect-time 2FA. Stores the server pending verification.
  const [totpForServer, setTotpForServer] = useState<ServerInfo | null>(null)
  const [pushApprovingServer, setPushApprovingServer] = useState<ServerInfo | null>(null)
  const [pushAuthAvailable, setPushAuthAvailable] = useState(false)
  // Where the approval asked for by connectManaged below stands, for the sheet to
  // show. null: the sheet asks for approvals itself, or the user enters a code.
  const [push, setPush] = useState<PushState | null>(null)
  const pushConnectRef = useRef<{ serverId: string; cancelled: boolean } | null>(null)

  // Optimistic "we just clicked Connect on a server" — surfaces immediately in
  // the orb, regardless of how long the daemon takes to ack.
  const [pendingServerId, setPendingServerId] = useState<string | null>(null)

  // Connect pressed on a server whose own network the device is on.
  const [localAsk, setLocalAsk] = useState<ServerInfo | null>(null)

  // Last successfully-connected managed server — survives reload via localStorage.
  const [lastServerId, setLastServerIdState] = useState<string | null>(() => {
    try { return localStorage.getItem(LAST_SERVER_KEY) } catch { return null }
  })
  const rememberLastServer = useCallback((id: string) => {
    setLastServerIdState(id)
    try { localStorage.setItem(LAST_SERVER_KEY, id) } catch { /* ignore */ }
  }, [])

  useEffect(() => {
    document.documentElement.style.setProperty('--titlebar-height', isMac ? '80px' : '16px')
    document.documentElement.style.setProperty('--window-drag', isMac ? 'drag' : 'no-drag')
  }, [])

  useEffect(() => { checkSetup().finally(() => setSetupChecked(true)) }, [])

  useEffect(() => {
    refresh()
    loadSettings()
    useOpenVPNStore.getState().load()
    useServerStatusStore.getState().load()
    const t = setInterval(refresh, 5000)
    return () => clearInterval(t)
  }, [])

  // Poll managed servers every 10s when logged in.
  useEffect(() => {
    if (!settings.logged_in) return
    loadServers()
    const t = setInterval(loadServers, 10_000)
    return () => clearInterval(t)
  }, [settings.logged_in])

  // Dashboards: fetched at sign-in (the entry shows only when there is one),
  // when opened, on window focus, and every few minutes while shown.
  useEffect(() => {
    if (!settings.logged_in || !settings.username) {
      useDashboardStore.getState().reset()
      setShowDashboard(false)
      return
    }
    const username = settings.username
    const refreshDash = () => { void useDashboardStore.getState().refresh(username) }
    refreshDash()
    let last = Date.now()
    const onFocus = () => {
      if (document.visibilityState === 'hidden' || Date.now() - last < DASH_FOCUS_MIN_GAP_MS) return
      last = Date.now()
      refreshDash()
    }
    window.addEventListener('focus', onFocus)
    document.addEventListener('visibilitychange', onFocus)
    const timer = setInterval(() => {
      if (document.visibilityState === 'hidden') return
      last = Date.now()
      refreshDash()
    }, showDashboard ? DASH_REFRESH_VISIBLE_MS : DASH_REFRESH_HIDDEN_MS)
    return () => {
      window.removeEventListener('focus', onFocus)
      document.removeEventListener('visibilitychange', onFocus)
      clearInterval(timer)
    }
  }, [settings.logged_in, settings.username, showDashboard])

  // Disable VPN on local network: the app checks at sign-in/start, every few
  // minutes and after a tunnel goes down, and pushes the verdicts; a window
  // focus asks for a check too (the app skips it if the last is recent).
  useEffect(() => {
    if (!settings.logged_in) {
      useLocalNetworkStore.getState().reset()
      return
    }
    const st = useLocalNetworkStore.getState()
    void st.load()
    const onFocus = () => {
      if (document.visibilityState === 'hidden') return
      managedLocalNetwork(true).then(st.apply).catch(() => {})
    }
    window.addEventListener('focus', onFocus)
    document.addEventListener('visibilitychange', onFocus)
    return () => {
      window.removeEventListener('focus', onFocus)
      document.removeEventListener('visibilitychange', onFocus)
    }
  }, [settings.logged_in, settings.username])

  // Another device can have imported or deleted a profile: the app asks the server
  // when its window comes to the front and when the list is opened. The answer
  // arrives with servers.changed.
  useEffect(() => {
    if (!settings.logged_in) return
    const onFront = () => { if (document.visibilityState !== 'hidden') void managedCheckServerNow() }
    if (showConns) onFront()
    window.addEventListener('focus', onFront)
    document.addEventListener('visibilitychange', onFront)
    return () => {
      window.removeEventListener('focus', onFront)
      document.removeEventListener('visibilitychange', onFront)
    }
  }, [settings.logged_in, showConns])

  // The last dashboard was taken away: back to the status view.
  useEffect(() => {
    if (!hasDashboards && showDashboard) setShowDashboard(false)
  }, [hasDashboards, showDashboard])

  // The installed version and update state come from the service; show them as
  // soon as someone is signed in, not only after the first check.
  useEffect(() => {
    if (!settings.logged_in) return
    getUpdateState()
      .then(st => { if (!useUpdateStore.getState().status) useUpdateStore.setState({ status: st }) })
      .catch(() => {})
  }, [settings.logged_in])

  // Client updates: the ProIdentity service checks every few minutes on its
  // own and installs with system rights. The app checks once at sign-in, which
  // also tells the service which server publishes updates.
  useEffect(() => {
    if (!settings.server_url || !settings.logged_in) return
    const first = setTimeout(() => useUpdateStore.getState().check({ silent: true }), 5_000)
    return () => clearTimeout(first)
  }, [settings.server_url, settings.logged_in])

  useEffect(() => {
    getUpdateState()
      .then(st => {
        // Opened by the service to offer an update, or reporting a failed one.
        if (st.state === 'failed' || st.state === 'available') useUpdateStore.getState().applyEvent(st)
        const key = 'proidentity.lastVersion'
        let last = ''
        try { last = localStorage.getItem(key) ?? '' } catch { /* ignore */ }
        if (last && st.current_version && last !== st.current_version && st.state !== 'failed') {
          toast(t('app.updatedTo', { version: st.current_version }), 'info', 8_000)
        }
        try { localStorage.setItem(key, st.current_version) } catch { /* ignore */ }
      })
      .catch(() => {})
  }, [])

  useEffect(() => {
    const rt = (window as any).runtime
    if (!rt?.EventsOn) return
    rt.EventsOn('tunnel.changed', (...args: unknown[]) => {
      const info = args[0] as TunnelInfo
      if (!info) return
      const prev = useTunnelStore.getState().tunnels.find(t => t.id === info.id)
      updateTunnel(info)
      if (info.status === 'error' && info.error && (prev?.status !== 'error' || prev.error !== info.error)) {
        toastFailure(info.error)
      }
    })
    rt.EventsOn('stats.update', (...args: unknown[]) => {
      const stats = args[0] as StatsInfo
      if (!stats) return
      updateStats(stats)
      pushSample(stats.tunnel_id, Date.now(), stats.rx_bytes, stats.tx_bytes)
    })
    // The only openvpn.changed subscription (see useOpenVPNStore).
    rt.EventsOn('openvpn.changed', (...args: unknown[]) => {
      const st = args[0] as OpenVPNStatus
      if (!st?.id) return
      const prev = useOpenVPNStore.getState().sessions[st.id]
      useOpenVPNStore.getState().apply(st)
      // Feed the same counters and chart the WireGuard tunnels use.
      if (st.status === 'connected') {
        const id = OVPN_PREFIX + st.id
        updateStats({ tunnel_id: id, rx_bytes: st.rx_bytes, tx_bytes: st.tx_bytes, last_handshake: st.connected_at ?? 0 })
        pushSample(id, Date.now(), st.rx_bytes, st.tx_bytes)
      }
      // Say why it failed even when the connections sheet is closed (e.g.
      // "... is already connected and also uses 172.16.0.0/24").
      if (st.status === 'error' && st.error && (prev?.status !== 'error' || prev.error !== st.error)) {
        toastFailure(`${st.name}: ${ovpnErrorText(st)}`)
      }
    })
    // An assigned WireGuard profile was taken down by the server (another
    // device took it, or it was unassigned), or an imported one was deleted,
    // or is shared now but couldn't be deleted here.
    rt.EventsOn('wgprofile.lost', (...args: unknown[]) => {
      const e = args[0] as { name?: string; reason?: string } | undefined
      if (e?.reason) toastFailure(e.name ? `${e.name}: ${e.reason}` : e.reason)
    })
    rt.EventsOn('update.state', (...args: unknown[]) => {
      const st = args[0] as UpdateState
      if (st) useUpdateStore.getState().applyEvent(st)
    })
    rt.EventsOn('servers.changed', () => {
      refresh()
      if (useManagedStore.getState().settings.logged_in) loadServers()
    })
    rt.EventsOn('server.status', (...args: unknown[]) => {
      const st = args[0] as ServerReachability
      if (!st) return
      if (applyServerStatus(st)) {
        toast(t('server.restored', { host: st.host }), 'success', 5_000)
        if (useManagedStore.getState().settings.logged_in) loadServers()
      }
    })
    rt.EventsOn('session.revoked', () => {
      toast(t('app.sessionRevoked'), 'revoked', 10_000)
      loadServers()
      refresh()
    })
    // The computer slept past the server's session timeout: the tunnel was dead
    // and has been removed, so a new connect works right away.
    rt.EventsOn('session.slept', () => {
      toast(t('app.sessionSlept'), 'warning', 10_000)
      loadServers()
      refresh()
    })
    // The same without a sleep: nothing came through the tunnel any more.
    rt.EventsOn('session.lost', () => {
      toast(t('app.sessionLost'), 'warning', 10_000)
      loadServers()
      refresh()
    })
    // The server wants the account set up first (own password, 2FA): show the
    // setup wizard instead of failing. The session stays.
    rt.EventsOn('auth.setup_required', () => {
      useAccountSetupStore.getState().openWizard()
    })
    rt.EventsOn('auth.expired', () => {
      useAccountSetupStore.getState().close()
      toast(t('app.sessionExpired'), 'warning', 8_000)
      refresh() // imported profiles that are connected stay up
      // Keep server_url + username + vpn_name so the login sheet is prefilled and
      // the app shell stays put — only the session is gone. Do NOT touch the setup
      // store: setup is still complete, we just need a fresh password/2FA.
      const prev = useManagedStore.getState().settings
      useManagedStore.setState({
        servers: [],
        settings: { ...prev, is_admin: false, logged_in: false },
        loading: false, error: null,
      })
      setShowLogin(true)
    })
    rt.EventsOn('installation_revoked', () => {
      useAccountSetupStore.getState().close()
      toast(t('app.installationRevoked'), 'revoked', 0)
      useTunnelStore.setState({ tunnels: [], selectedId: null, stats: {}, loading: false })
      refresh() // profiles that are only on this device stay
      useManagedStore.setState({
        servers: [],
        settings: { server_url: '', username: '', is_admin: false, logged_in: false, vpn_name: '', totp_enabled: false },
        loading: false, error: null,
      })
      useSetupStore.setState({ setupDone: false, step: 'mode', mode: null, serverURL: '', deviceName: '', loading: false, error: null })
      try { localStorage.removeItem(LAST_SERVER_KEY) } catch { /* ignore */ }
      setLastServerIdState(null)
    })
    rt.EventsOn('localnetwork.changed', (...args: unknown[]) => {
      useLocalNetworkStore.getState().apply(args[0] as LocalNetworkResult)
    })
  }, [])

  // Garbage-collect throughput history for tunnels that have been removed.
  useEffect(() => {
    const ids = new Set(tunnels.map(t => t.id))
    for (const s of Object.values(ovpnSessions)) if (isLive(s)) ids.add(OVPN_PREFIX + s.id)
    Object.keys(useTrafficHistory.getState().history).forEach(id => {
      if (!ids.has(id)) resetHistory(id)
    })
  }, [tunnels, ovpnSessions])

  // Resolve focused tunnel — real first, then synthesized from pending or
  // last-known server so the main UI is never empty unless you've truly never
  // connected.
  const preferredManagedServer = useMemo<ServerInfo | null>(() => {
    const last = lastServerId ? servers.find(s => s.server.id === lastServerId)?.server : null
    return last ?? servers[0]?.server ?? null
  }, [servers, lastServerId])

  const focusedTunnel = useMemo<TunnelInfo | null>(() => {
    // 1. Live tunnel takes precedence: WireGuard, then OpenVPN, then a
    //    WireGuard tunnel that failed (so its error stays visible).
    const live = tunnels.find(t => ['connected', 'connecting', 'reconnecting'].includes(t.status as any))
    if (live) return live
    const ovpn = Object.values(ovpnSessions).filter(isLive)
    const ovpnLive = ovpn.find(s => s.status === 'connected') ?? ovpn[0]
    if (ovpnLive) return openvpnAsTunnel(ovpnLive)
    const failed = tunnels.find(t => t.status === 'error')
    if (failed) return failed

    // 2. Optimistic pending — set synchronously by the Connect button.
    if (pendingServerId) {
      const srv = servers.find(s => s.server.id === pendingServerId)?.server
      if (srv) return synthFromServer(srv, 'connecting')
    }

    // 3. The user previously selected one; honor that.
    if (selectedId) {
      const sel = tunnels.find(t => t.id === selectedId)
      if (sel) return sel
    }

    // 4. Any imported tunnel (these persist across disconnects, so this brings
    //    back the last imported tunnel in disconnected state automatically).
    if (tunnels[0]) return tunnels[0]

    // 5. Last-known managed server — synthesized in disconnected state.
    if (preferredManagedServer) {
      const connectingServer = servers.find(s => s.server.id === preferredManagedServer.id)?.connecting
      return synthFromServer(preferredManagedServer, connectingServer ? 'connecting' : 'disconnected')
    }

    return null
  }, [tunnels, ovpnSessions, servers, selectedId, pendingServerId, preferredManagedServer])

  // When a real tunnel for the pending server materializes (or the connect
  // succeeded and the server now has a tunnelId), clear the optimistic flag.
  // Also clear if no tunnel is live and the server isn't connecting — prevents
  // stale "connecting" state after disconnect.
  useEffect(() => {
    if (!pendingServerId) return
    const srv = servers.find(s => s.server.id === pendingServerId)
    if (srv?.tunnelId && tunnels.some(t => t.id === srv.tunnelId)) {
      setPendingServerId(null)
      return
    }
    if (totpForServer?.id === pendingServerId || pushApprovingServer?.id === pendingServerId) {
      return
    }
    if (!srv?.connecting && !tunnels.some(t => t.status === 'connecting')) {
      const timeout = setTimeout(() => setPendingServerId(null), 3000)
      return () => clearTimeout(timeout)
    }
  }, [tunnels, servers, pendingServerId, totpForServer?.id, pushApprovingServer?.id])

  // Persist the most recently connected managed server.
  useEffect(() => {
    if (!focusedTunnel || isSynth(focusedTunnel)) return
    if (focusedTunnel.is_managed && focusedTunnel.status === 'connected') {
      const owner = servers.find(s => s.tunnelId === focusedTunnel.id)
      if (owner) rememberLastServer(owner.server.id)
    }
  }, [focusedTunnel, servers, rememberLastServer])

  // Sync selected id with focused (so the connections list highlights right).
  useEffect(() => {
    if (focusedTunnel && !isSynth(focusedTunnel) && !isOpenVPNTunnel(focusedTunnel) && focusedTunnel.id !== selectedId) {
      setSelected(focusedTunnel.id)
    }
  }, [focusedTunnel?.id])

  const closeVerification = useCallback(() => {
    setTotpForServer(null)
    setPush(null)
    setPushAuthAvailable(false)
  }, [])

  // Connect with an approval from the phone. What fails now isn't about the
  // approval, so the sheet closes and the reason is shown like any failed connect.
  const connectApproved = useCallback(async (srv: ServerInfo, requestId: string, cancelled: () => boolean = () => false) => {
    const update = (result: Partial<ServerStatus>) => useManagedStore.setState(s => ({
      servers: s.servers.map(ss => ss.server.id === srv.id ? { ...ss, connecting: false, ...result } : ss),
    }))
    try {
      const tunnel = await withConnectTimeout(
        managedConnectServerPush(srv.id, srv.name, requestId),
        CONNECT_TIMEOUT_MS,
      )
      update({ connected: true, tunnelId: tunnel.id, error: null })
    } catch (e) {
      if (cancelled()) return
      console.warn('push connect failed', e)
      const msg = errorText(e)
      update({ error: msg })
      setPendingServerId(null)
      closeVerification()
      if (!signInEnded(e)) toastFailure(msg.slice(Math.max(0, msg.indexOf("Can't connect:"))))
      return
    }
    rememberLastServer(srv.id)
    closeVerification()
    await loadServers()
  }, [closeVerification, loadServers, rememberLastServer])

  // Connect a managed server. Always attempts the connect first so the server
  // can tell us whether push auth or classic TOTP is required.
  const connectManaged = useCallback(async (srv: ServerInfo) => {
    if (pushConnectRef.current?.serverId === srv.id && !pushConnectRef.current.cancelled) {
      return
    }
    setPendingServerId(srv.id)
    try {
      await withConnectTimeout(connectServer(srv), CONNECT_TIMEOUT_MS)
      rememberLastServer(srv.id)
    } catch (e: any) {
      const msg = errorText(e)
      if (isSetupRequiredError(e)) {
        // The store has opened the account setup wizard.
        setPendingServerId(null)
        setPushApprovingServer(null)
        return
      }
      if (msg.includes('require_push_auth')) {
        if (pushConnectRef.current) pushConnectRef.current.cancelled = true
        const run = { serverId: srv.id, cancelled: false }
        pushConnectRef.current = run
        // Open the verification sheet in push mode (waiting + switch-to-code + cancel).
        setPushApprovingServer(null)
        setPushAuthAvailable(true)
        setPush({ status: 'pending' })
        setTotpForServer(srv)
        setPendingServerId(srv.id)
        try {
          const answer = await askPhone(
            () => managedCreatePushAuth(`Connect to ${srv.name}`), managedPollPushAuth, () => run.cancelled)
          if (!answer) return
          if (answer.status === 'ended') {
            setPendingServerId(null)
            closeVerification()
            return
          }
          // Unless approved, the sheet stays open for a code, another try or cancel.
          setPush(answer)
          if (answer.status === 'approved') await connectApproved(srv, answer.requestId, () => run.cancelled)
        } finally {
          if (pushConnectRef.current === run) pushConnectRef.current = null
        }
      } else if (msg.includes('require_totp') || msg.includes('totp')) {
        setPendingServerId(null)
        setPushApprovingServer(null)
        setPush(null)
        setPushAuthAvailable(false)
        setTotpForServer(srv)
      } else {
        setPendingServerId(null)
        setPushApprovingServer(null)
        console.warn('connect failed', e)
        if (msg.includes("Can't connect:")) toastFailure(msg.slice(msg.indexOf("Can't connect:")))
      }
    }
  }, [connectServer, connectApproved, closeVerification, rememberLastServer])

  // Connect pressed on a managed server: on that server's own network the VPN
  // isn't needed, so ask first (Cancel is the default). The verdict is made
  // fresh before acting (short busy state, at most ~3 s).
  const connectManagedChecked = useCallback(async (srv: ServerInfo) => {
    const local = await useLocalNetworkStore.getState().ensureFresh()
    if (isLocalServer(local, srv.id)) {
      setPendingServerId(null)
      setLocalAsk(srv)
      return
    }
    await connectManaged(srv)
  }, [connectManaged])

  // Primary action — routes based on synthetic vs real, managed vs imported.
  const handleConnect = useCallback(async () => {
    const t = focusedTunnel
    if (!t) {
      if (preferredManagedServer) await connectManagedChecked(preferredManagedServer)
      return
    }
    if (isOpenVPNTunnel(t)) return // started from the connections sheet
    if (isSynth(t)) {
      const serverId = t.id.replace('__synth_', '')
      const srv = servers.find(s => s.server.id === serverId)?.server ?? preferredManagedServer
      if (!srv) return
      await connectManagedChecked(srv)
    } else {
      try {
        await withConnectTimeout(connect(t.id), CONNECT_TIMEOUT_MS)
      } catch (e: any) {
        console.warn('connect failed', e)
        if (tellHere(e)) toastFailure(errorText(e))
      }
    }
  }, [focusedTunnel, servers, preferredManagedServer, connectManagedChecked, connect])

  // Disconnect any live connection by id (WireGuard tunnel or `ovpn:` session).
  const disconnectById = useCallback(async (id: string) => {
    try {
      if (id.startsWith(OVPN_PREFIX)) {
        await managedDisconnectOpenVPN(id.slice(OVPN_PREFIX.length))
        await useOpenVPNStore.getState().load()
        return
      }
      const t = useTunnelStore.getState().tunnels.find(x => x.id === id)
      if (t?.is_managed) {
        await managedDisconnectByTunnelID(id)
        await loadServers()
      } else {
        await disconnect(id)
      }
    } catch (e: any) {
      toast(errorText(e), 'warning', 6000)
    }
  }, [disconnect, loadServers])

  const handleDisconnect = useCallback(async () => {
    const t = focusedTunnel
    if (!t || isSynth(t)) return
    setPendingServerId(null)
    await disconnectById(t.id)
  }, [focusedTunnel, disconnectById])

  // Called by the connections list the instant Connect is clicked, before
  // the awaited API call returns.
  const handleConnectIntent = useCallback((srv: ServerInfo) => {
    setPendingServerId(srv.id)
  }, [])

  // Re-open the first-run setup wizard from Settings.
  const handleReRunSetup = useCallback(() => {
    setShowSettings(false)
    setWizardFromSettings(true)
    useSetupStore.setState({ setupDone: false, step: 'mode', mode: null, error: null })
  }, [])

  // When the update prompt appears (the service found an update), bring the
  // full window forward even if the app sits in the tray or behind other
  // windows. Briefly "always on top" gets past Windows' focus-steal guard.
  const updatePromptOpen = useUpdateStore(s => s.shouldPrompt())
  useEffect(() => {
    if (!updatePromptOpen) return
    WindowShow()
    WindowUnminimise()
    WindowSetAlwaysOnTop(true)
    const t = setTimeout(() => WindowSetAlwaysOnTop(false), 1500)
    return () => clearTimeout(t)
  }, [updatePromptOpen])

  const localNetworkDialog = (
    <>
      <LocalNetworkDialog
        serverName={localAsk ? (localAsk.name || settings.vpn_name || '') : null}
        onCancel={() => setLocalAsk(null)}
        onConnectAnyway={() => {
          const srv = localAsk
          setLocalAsk(null)
          if (srv) void connectManaged(srv)
        }}
      />
      <LocalNetworkChecking />
    </>
  )

  if (!setupChecked) return null
  if (!setupDone) {
    const handleWizardClose = wizardFromSettings
      ? () => { setWizardFromSettings(false); useSetupStore.setState({ setupDone: true }) }
      : undefined
    return <SetupWizard onClose={handleWizardClose} />
  }

  // Account setup required by the organisation: nothing else works until done.
  if (accountSetupOpen) {
    return (
      <ErrorBoundary>
        <AccountSetupWizard />
        <ToastContainer />
      </ErrorBoundary>
    )
  }

  const remoteShown = !!remote && showRemote
  return (
    <div className="flex flex-col h-full bg-background">
      <Topbar
        onImport={() => setShowImport(true)}
        canImport={settings.allow_personal_import !== false}
        onSettings={() => setShowSettings(true)}
        onSignIn={!settings.logged_in ? () => setShowLogin(true) : undefined}
        onSignOut={settings.logged_in ? () => logout() : undefined}
        onOpenConnections={() => setShowConns(true)}
        onOpenConfig={() => setShowConfig(true)}
        configEnabled={!!focusedTunnel && !isSynth(focusedTunnel) && !isOpenVPNTunnel(focusedTunnel) && !focusedTunnel.id.startsWith('wgp:')}
        onToggleDashboard={settings.logged_in && hasDashboards ? () => { setShowDashboard(v => remoteShown || !v); setShowRemote(false) } : undefined}
        dashboardActive={showDashboard && !remoteShown}
        remote={remote ? { title: remote.title, icon: remote.icon, active: remoteShown, onToggle: () => setShowRemote(v => !v) } : undefined}
      />

      <ServerStatusBanner className="mx-4 mt-3 flex-shrink-0" />

      <main className="relative flex-1 overflow-hidden flex">
        <ErrorBoundary>
          {remote?.page(remoteShown, () => setShowRemote(false))}
          {!remoteShown && (showDashboard && hasDashboards ? (
            <DashboardView onConnectManaged={connectManaged} onClose={() => setShowDashboard(false)} />
          ) : (
            <MissionControl
              tunnel={focusedTunnel}
              onOpenConnections={() => setShowConns(true)}
              onImport={settings.allow_personal_import !== false ? () => setShowImport(true) : undefined}
              onConnect={handleConnect}
              onDisconnect={handleDisconnect}
            />
          ))}
          {!remoteShown && <ActiveConnections focusedId={focusedTunnel?.id} onDisconnect={disconnectById} />}
        </ErrorBoundary>
      </main>

      <ImportSheet open={showImport} onClose={() => setShowImport(false)} />

      <Sheet
        open={showConns}
        onClose={() => setShowConns(false)}
        title={t('common.connections')}
        description={t('app.connectionsDesc')}
      >
        <ErrorBoundary>
          <ConnectionsList
            onConnected={() => setShowConns(false)}
            onConnectIntent={handleConnectIntent}
            onConnectManaged={connectManagedChecked}
            onSignIn={() => { setShowConns(false); setShowLogin(true) }}
            onImportWireGuard={settings.allow_personal_import !== false ? () => { setShowConns(false); setShowImport(true) } : undefined}
          />
        </ErrorBoundary>
      </Sheet>

      <Sheet
        open={showConfig}
        onClose={() => setShowConfig(false)}
        title={t('common.configuration')}
        description={focusedTunnel?.name}
        widthPx={460}
      >
        <ErrorBoundary>
          {focusedTunnel && !isSynth(focusedTunnel) && !isOpenVPNTunnel(focusedTunnel) && !focusedTunnel.id.startsWith('wgp:')
            ? <ConfigDisclosure tunnel={focusedTunnel} />
            : <p className="text-sm text-muted-foreground">{t('app.noTunnelSelected')}</p>}
        </ErrorBoundary>
      </Sheet>

      <SettingsSheet
        open={showSettings}
        onClose={() => setShowSettings(false)}
        onReRunSetup={handleReRunSetup}
        onSignIn={() => { setShowSettings(false); setShowLogin(true) }}
      />

      <LoginSheet
        open={showLogin}
        onClose={() => setShowLogin(false)}
        onLoggedIn={() => { setShowLogin(false); loadServers() }}
      />

      <TotpPromptSheet
        open={!!totpForServer}
        serverName={totpForServer?.name}
        pushAuthEnabled={pushAuthAvailable}
        externalPush={push}
        onTakeOver={() => { if (pushConnectRef.current) pushConnectRef.current.cancelled = true; setPush(null) }}
        onCancel={() => {
          if (pushConnectRef.current) pushConnectRef.current.cancelled = true
          setPush(null)
          setTotpForServer(null)
          setPendingServerId(null)
        }}
        onSubmit={async (code) => {
          if (!totpForServer) return
          if (pushConnectRef.current) pushConnectRef.current.cancelled = true
          setPush(null)
          setPendingServerId(totpForServer.id)
          try {
            await withConnectTimeout(connectServer(totpForServer, code), CONNECT_TIMEOUT_MS)
            setTotpForServer(null)
          } catch (e) {
            setPendingServerId(null)
            throw e
          }
        }}
        onPushApproved={async (requestId) => {
          if (!totpForServer) return
          setPendingServerId(totpForServer.id)
          await connectApproved(totpForServer, requestId)
        }}
      />

      {localNetworkDialog}
      <UpdatePrompt />
      <ToastContainer />
    </div>
  )
}
