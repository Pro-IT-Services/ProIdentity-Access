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
import { TrayMiniDashboard } from './components/tray/TrayMiniDashboard'
import { Sheet } from './components/ui/Sheet'
import SetupWizard from './components/SetupWizard'
import ErrorBoundary from './components/ErrorBoundary'
import { ToastContainer, toast } from './components/ui/Toast'
import { t } from './i18n'
import {
  getUpdateState,
  managedConnectServerPush,
  managedCreatePushAuth,
  managedDisconnectByTunnelID,
  managedDisconnectOpenVPN,
  managedPollPushAuth,
  placeTrayWindow,
} from './wailsbridge'
import type { ServerInfo, StatsInfo, TunnelInfo } from './types'
import type { OpenVPNStatus, UpdateState, ServerReachability } from './wailsbridge'
import {
  ScreenGetAll,
  WindowCenter,
  WindowHide,
  WindowSetAlwaysOnTop,
  WindowSetMaxSize,
  WindowSetMinSize,
  WindowSetPosition,
  WindowSetSize,
  WindowShow,
  WindowUnminimise,
} from '../wailsjs/runtime/runtime'

const LAST_SERVER_KEY = 'proidentity:lastServerId'
// Longer than the slowest connect the app itself allows (a session request, then
// up to 25 s trying the server's addresses, see connectCandidatesTimeout in
// app.go). Giving up sooner would report "not connected" while the tunnel is
// still coming up behind the message.
const CONNECT_TIMEOUT_MS = 45_000

/** Rejects with a "Connect: timed out" error if p takes longer than ms. */
function withConnectTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return Promise.race([
    p,
    new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error(t('app.connectTimedOut', { seconds: ms / 1000 }))), ms),
    ),
  ])
}

const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))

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

// A failed connect can be reported twice (the API call's error and the
// service's status event); show each message once.
let lastFailure = { msg: '', at: 0 }
function toastFailure(msg: string) {
  const now = Date.now()
  if (msg === lastFailure.msg && now - lastFailure.at < 5000) return
  lastFailure = { msg, at: now }
  toast(msg, 'warning', 10_000)
}

function isSynth(t: TunnelInfo | null): boolean {
  return !!t && t.id.startsWith('__synth_')
}

export default function App() {
  const { tunnels, refresh, updateStats, updateTunnel, selectedId, setSelected, connect, disconnect } = useTunnelStore()
  const { servers, loadSettings, loadServers, connectServer, settings, logout } = useManagedStore()
  const { setupDone, checkSetup } = useSetupStore()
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
  const [trayPopoverOpen, setTrayPopoverOpen] = useState(false)

  // TOTP prompt for connect-time 2FA. Stores the server pending verification.
  const [totpForServer, setTotpForServer] = useState<ServerInfo | null>(null)
  const [pushApprovingServer, setPushApprovingServer] = useState<ServerInfo | null>(null)
  const [pushAuthAvailable, setPushAuthAvailable] = useState(false)
  // Live status of a connect-time push approval driven by the poll loop below,
  // so the main-window sheet can show "waiting / denied / expired".
  const [pushStatus, setPushStatus] = useState<string>('pending')
  const [pushDriven, setPushDriven] = useState(false)
  const pushConnectRef = useRef<{ serverId: string; cancelled: boolean } | null>(null)

  // Optimistic "we just clicked Connect on a server" — surfaces immediately in
  // the orb, regardless of how long the daemon takes to ack.
  const [pendingServerId, setPendingServerId] = useState<string | null>(null)

  // Last successfully-connected managed server — survives reload via localStorage.
  const [lastServerId, setLastServerIdState] = useState<string | null>(() => {
    try { return localStorage.getItem(LAST_SERVER_KEY) } catch { return null }
  })
  const rememberLastServer = useCallback((id: string) => {
    setLastServerIdState(id)
    try { localStorage.setItem(LAST_SERVER_KEY, id) } catch { /* ignore */ }
  }, [])

  useEffect(() => {
    const isMac = /Macintosh|MacIntel|MacPPC|Mac68K/.test(navigator.userAgent)
    document.documentElement.style.setProperty('--titlebar-height', isMac ? '80px' : '16px')
    document.documentElement.style.setProperty('--tray-safe-top', isMac ? '44px' : '0px')
    document.documentElement.style.setProperty('--tray-safe-left', '16px')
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

  const openTrayPopover = useCallback(() => {
    const isMac = /Macintosh|MacIntel|MacPPC|Mac68K/.test(navigator.userAgent)
    const width = 430
    const height = isMac ? 540 : 580
    setTrayPopoverOpen(true)
    if (settings.logged_in) {
      loadServers().catch(() => {})
    }
    WindowSetMinSize(width, height)
    WindowSetMaxSize(width, height)
    WindowSetSize(width, height)

    // Fallback (non-Windows): the Wails runtime, always on the primary screen.
    // macOS keeps the popover top-right under the menu bar, next to the tray icon.
    const placeWithRuntime = () => ScreenGetAll()
      .then(screens => {
        const screen = screens.find(s => s.isPrimary) ?? screens.find(s => s.isCurrent) ?? screens[0]
        if (!screen) { WindowCenter(); return }
        const x = Math.max(16, screen.width - width - 16)
        const y = isMac ? 32 : Math.max(16, screen.height - height - 72)
        WindowSetPosition(x, y)
      })
      .catch(() => WindowCenter())

    // Windows: native placement in the primary monitor's work area (excludes the
    // taskbar, handles DPI and multiple screens). Position first, then show.
    placeTrayWindow(width, height)
      .then(placed => (placed ? undefined : placeWithRuntime()))
      .finally(() => {
        WindowSetAlwaysOnTop(true)
        WindowShow()
        WindowUnminimise()
      })
  }, [loadServers, settings.logged_in])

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
    // device took it, or it was unassigned).
    rt.EventsOn('wgprofile.lost', (...args: unknown[]) => {
      const e = args[0] as { name?: string; reason?: string } | undefined
      if (e?.reason) toastFailure(e.name ? `${e.name}: ${e.reason}` : e.reason)
    })
    rt.EventsOn('update.state', (...args: unknown[]) => {
      const st = args[0] as UpdateState
      if (st) useUpdateStore.getState().applyEvent(st)
    })
    rt.EventsOn('servers.changed', () => {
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
    rt.EventsOn('auth.expired', () => {
      toast(t('app.sessionExpired'), 'warning', 8_000)
      useTunnelStore.setState({ tunnels: [], selectedId: null, stats: {}, loading: false })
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
      toast(t('app.installationRevoked'), 'revoked', 0)
      useTunnelStore.setState({ tunnels: [], selectedId: null, stats: {}, loading: false })
      useManagedStore.setState({
        servers: [],
        settings: { server_url: '', username: '', is_admin: false, logged_in: false, vpn_name: '', totp_enabled: false },
        loading: false, error: null,
      })
      useSetupStore.setState({ setupDone: false, step: 'mode', mode: null, serverURL: '', deviceName: '', loading: false, error: null })
      try { localStorage.removeItem(LAST_SERVER_KEY) } catch { /* ignore */ }
      setLastServerIdState(null)
    })
    rt.EventsOn('tray:popover', openTrayPopover)
    rt.EventsOn('tray:show-main', () => setTrayPopoverOpen(false))
  }, [openTrayPopover])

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
      const msg = String(e?.message ?? e)
      if (msg.includes('require_push_auth')) {
        if (pushConnectRef.current) pushConnectRef.current.cancelled = true
        const run = { serverId: srv.id, cancelled: false }
        pushConnectRef.current = run
        // Open the verification sheet in push mode (waiting + switch-to-code + cancel).
        setPushApprovingServer(null)
        setPushAuthAvailable(true)
        setPushDriven(true)
        setPushStatus('pending')
        setTotpForServer(srv)
        setPendingServerId(srv.id)
        try {
          const push = await managedCreatePushAuth(`Connect to ${srv.name}`)
          for (let attempt = 0; attempt < 45; attempt += 1) {
            if (run.cancelled) return
            await delay(2000)
            if (run.cancelled) return
            const status = await managedPollPushAuth(push.request_id)
            if (run.cancelled) return
            setPushStatus(status)
            if (status === 'approved') {
              const tunnel = await withConnectTimeout(
                managedConnectServerPush(srv.id, srv.name, push.request_id),
                CONNECT_TIMEOUT_MS,
              )
              useManagedStore.setState(s => ({
                servers: s.servers.map(ss =>
                  ss.server.id === srv.id
                    ? { ...ss, connected: true, connecting: false, tunnelId: tunnel.id, error: null }
                    : ss
                ),
              }))
              rememberLastServer(srv.id)
              setTotpForServer(null)
              setPushDriven(false)
              setPushAuthAvailable(false)
              await loadServers()
              return
            }
            // Denied/expired: keep the sheet open so the user can enter a code or cancel.
            if (status === 'denied' || status === 'expired') return
          }
          setPushStatus('expired') // ran out of attempts
        } catch (pushErr: any) {
          if (!run.cancelled) {
            console.warn('push connect failed', pushErr)
            setPushStatus('expired')
          }
        } finally {
          if (pushConnectRef.current === run) pushConnectRef.current = null
        }
      } else if (msg.includes('require_totp') || msg.includes('totp')) {
        setPendingServerId(null)
        setPushApprovingServer(null)
        setPushDriven(false)
        setPushAuthAvailable(false)
        setTotpForServer(srv)
      } else {
        setPendingServerId(null)
        setPushApprovingServer(null)
        console.warn('connect failed', e)
        if (msg.includes("Can't connect:")) toastFailure(msg.slice(msg.indexOf("Can't connect:")))
      }
    }
  }, [connectServer, loadServers, rememberLastServer])

  // Primary action — routes based on synthetic vs real, managed vs imported.
  const handleConnect = useCallback(async () => {
    const t = focusedTunnel
    if (!t) {
      if (preferredManagedServer) await connectManaged(preferredManagedServer)
      return
    }
    if (isOpenVPNTunnel(t)) return // started from the connections sheet
    if (isSynth(t)) {
      const serverId = t.id.replace('__synth_', '')
      const srv = servers.find(s => s.server.id === serverId)?.server ?? preferredManagedServer
      if (!srv) return
      await connectManaged(srv)
    } else {
      try {
        await withConnectTimeout(connect(t.id), CONNECT_TIMEOUT_MS)
      } catch (e: any) {
        console.warn('connect failed', e)
      }
    }
  }, [focusedTunnel, servers, preferredManagedServer, connectManaged, connect])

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
      toast(String(e?.message ?? e), 'warning', 6000)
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

  const restoreMainWindow = useCallback(() => {
    setTrayPopoverOpen(false)
    WindowSetAlwaysOnTop(false)
    WindowSetMaxSize(0, 0)
    WindowSetMinSize(800, 580)
    WindowSetSize(960, 660)
    WindowCenter()
  }, [])

  const closeTrayPopover = useCallback(() => {
    setTrayPopoverOpen(false)
    WindowSetAlwaysOnTop(false)
    WindowHide()
  }, [])

  // When the update prompt appears (the service found an update), bring the
  // full window forward even if the app sits in the tray or behind other
  // windows. Briefly "always on top" gets past Windows' focus-steal guard.
  const updatePromptOpen = useUpdateStore(s => s.shouldPrompt())
  useEffect(() => {
    if (!updatePromptOpen) return
    restoreMainWindow()
    WindowShow()
    WindowUnminimise()
    WindowSetAlwaysOnTop(true)
    const t = setTimeout(() => WindowSetAlwaysOnTop(false), 1500)
    return () => clearTimeout(t)
  }, [updatePromptOpen, restoreMainWindow])

  if (!setupChecked) return null
  if (!setupDone) {
    const handleWizardClose = wizardFromSettings
      ? () => { setWizardFromSettings(false); useSetupStore.setState({ setupDone: true }) }
      : undefined
    return <SetupWizard onClose={handleWizardClose} />
  }

  const focusedStats = focusedTunnel && !isSynth(focusedTunnel)
    ? useTunnelStore.getState().stats[focusedTunnel.id]
    : undefined
  const focusedHistory = focusedTunnel && !isSynth(focusedTunnel)
    ? (useTrafficHistory.getState().history[focusedTunnel.id] ?? [])
    : []

  if (trayPopoverOpen) {
    const authState =
      pushApprovingServer ? 'approving'
      : totpForServer ? (pushAuthAvailable ? 'approving' : 'required')
      : settings.logged_in ? 'push'
      : 'disabled'
    return (
      <ErrorBoundary>
        <TrayMiniDashboard
          tunnel={focusedTunnel}
          stats={focusedStats}
          history={focusedHistory}
          settings={settings}
          authState={authState}
          onConnect={handleConnect}
          onDisconnect={handleDisconnect}
          onOpenApp={restoreMainWindow}
          onClose={closeTrayPopover}
        />
        <ToastContainer />
      </ErrorBoundary>
    )
  }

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
      />

      <ServerStatusBanner className="mx-4 mt-3 flex-shrink-0" />

      <main className="relative flex-1 overflow-hidden flex">
        <ErrorBoundary>
          <MissionControl
            tunnel={focusedTunnel}
            onOpenConnections={() => setShowConns(true)}
            onImport={settings.allow_personal_import !== false ? () => setShowImport(true) : undefined}
            onConnect={handleConnect}
            onDisconnect={handleDisconnect}
          />
          <ActiveConnections focusedId={focusedTunnel?.id} onDisconnect={disconnectById} />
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
            onConnectManaged={connectManaged}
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
        externalPushStatus={pushDriven ? pushStatus : undefined}
        onSwitchToCode={() => { if (pushConnectRef.current) pushConnectRef.current.cancelled = true; setPushDriven(false) }}
        onCancel={() => {
          if (pushConnectRef.current) pushConnectRef.current.cancelled = true
          setPushDriven(false)
          setTotpForServer(null)
          setPendingServerId(null)
        }}
        onSubmit={async (code) => {
          if (!totpForServer) return
          if (pushConnectRef.current) pushConnectRef.current.cancelled = true
          setPushDriven(false)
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
          try {
            await withConnectTimeout(
              managedConnectServerPush(totpForServer.id, totpForServer.name, requestId),
              CONNECT_TIMEOUT_MS,
            )
            setTotpForServer(null)
          } catch (e) {
            setPendingServerId(null)
            throw e
          }
        }}
      />

      <UpdatePrompt />
      <ToastContainer />
    </div>
  )
}
