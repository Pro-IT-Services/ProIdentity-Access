// Stands in for the Go side and the Wails runtime in the page tests. window.__scenario
// is what the test wants: see cases.mjs. An answer list gives its last one again and again.
(() => {
  const scenario = window.__scenario
  const calls = window.__calls = []
  const seen = window.__seen = [] // every text the page has shown
  const blocked = window.__blocked = [] // what the content policy didn't allow
  document.addEventListener('securitypolicyviolation', e => blocked.push(`${e.effectiveDirective} ${e.blockedURI}`))
  const handlers = {}
  window.runtime = new Proxy({}, {
    get: (_, name) => name === 'EventsOn' || name === 'EventsOnMultiple'
      ? (event, handler) => { (handlers[event] ??= []).push(handler); return () => {} }
      : () => {},
  })
  const emit = window.__emit = (event, ...data) => (handlers[event] || []).forEach(handler => handler(...data))

  const tunnel = (id, name, status = 'disconnected', addresses = []) =>
    ({ id, name, status, addresses, dns: [], mtu: 0, listen_port: 0, private_key: '', peers: [] })
  const state = window.__state = {
    signedIn: scenario.signedIn !== false,
    importsAllowed: true,
    server: scenario.standalone ? '' : 'https://vpn.example.com',
    user: '',
    count: 0,
    slowList: 0,
    saved: !!scenario.saved, // the password of the OpenVPN profile
    tunnels: (scenario.tunnels || []).map(t => tunnel(...t)),
  }
  const isShared = t => t.id.startsWith('uconf:')
  const wait = ms => new Promise(resolve => setTimeout(resolve, ms))

  // The next answer from scenario[name]: 'ok', or { err, off, expire } for a failure.
  const answer = async name => {
    const list = scenario[name] || ['ok']
    const a = list.length > 1 ? list.shift() : list[0]
    await wait(scenario.slow || 60)
    if (a.off) state.importsAllowed = false
    if (a.expire) window.__endSignIn()
    if (a.err) throw new Error(a.err)
    return a
  }
  // The sign-in runs out: a shared profile that is connected stays.
  window.__endSignIn = () => {
    state.signedIn = false
    state.tunnels = state.tunnels.filter(t => !isShared(t) || t.status === 'connected')
    emit('auth.expired')
  }
  const signOut = () => {
    state.signedIn = false
    state.user = ''
    state.tunnels = state.tunnels.filter(t => !isShared(t))
  }

  const go = {
    SystemLanguage: () => scenario.lang || 'en',
    ManagedCheckSetup: () => true,
    ManagedGetSetupStep: () => 'done',
    ManagedGetSettings: () => ({
      server_url: state.server, username: state.user || (state.signedIn ? 'anna' : ''), is_admin: false,
      logged_in: state.signedIn, vpn_name: 'Example', totp_enabled: true, allow_personal_import: state.importsAllowed,
    }),
    ManagedSaveServerURL: url => { if (url !== state.server) signOut(); state.server = url },
    ManagedDefaultDeviceName: () => 'PC',
    ManagedListServers: () => {
      if (!state.signedIn) throw new Error('not logged in')
      return scenario.servers ? [{ id: 's1', name: 'Office', endpoint: 'vpn.example.com', port: 51820, public_key: '', subnet: '10.0.0.0/24' }] : []
    },
    ManagedActiveServers: () => state.tunnels.filter(t => t.id.startsWith('managed-') && t.status === 'connected').map(t => t.id.slice(8)),
    ManagedConnectServer: async (id, name) => {
      await answer('connectServer')
      const t = tunnel(`managed-${id}`, name, 'connected', ['10.0.0.7/32'])
      state.tunnels.push(t)
      emit('tunnel.changed', { ...t })
      return { ...t }
    },
    ManagedLocalNetwork: () => ({ servers: {}, checked_at: Date.now(), paused: false }),
    ManagedListWireGuardProfiles: () => [],
    ManagedListOpenVPNProfiles: async () => {
      await wait(scenario.slowProfiles || 0)
      return scenario.openvpn ? [{
        id: 'o1', name: 'Accounting', source: 'local', dev_type: 'tun', has_saved_password: state.saved, has_saved_passphrase: false,
        requires_totp: !('saved' in scenario), auth_user_pass: 'saved' in scenario,
      }] : []
    },
    ManagedListOpenVPNSessions: () => [],
    ManagedConnectOpenVPN: async (...args) => {
      await answer('connectOpenVPN')
      if (args.at(-1)) state.saved = true
    },
    ForgetOpenVPNPassword: async () => {
      await answer('forget')
      state.saved = false
    },
    ManagedGetDashboards: () => ({ version: '1', dashboards: scenario.dashboards || [], images: {}, servers: { s1: 'Office' } }),
    ManagedServerStatus: () => ({ reachable: true, host: 'vpn.example.com', down_since: 0, http_status: 0 }),
    ManagedTrustCertificate: () => {},
    ManagedLogin: async name => {
      await answer('login')
      if (name !== state.user) signOut()
      state.signedIn = true
      state.user = name
      return { username: name, is_admin: false, require_totp: false, totp_enabled: false }
    },
    ManagedLogout: signOut,
    UpdateState: () => ({ state: 'idle', supported: true, current_version: '0.0.0', ...scenario.update }),
    CheckForUpdate: async () => {
      await answer('checkUpdate')
      return { state: 'up_to_date', supported: true, current_version: '0.0.0', ...scenario.update }
    },
    InstallUpdate: () => {},
    SnoozeUpdate: () => {},
    UninstallApp: () => answer('uninstall'),
    IsDaemonRunning: () => true,
    GetStats: id => ({ tunnel_id: id, rx_bytes: 0, tx_bytes: 0, last_handshake: 0, ...scenario.stats }),
    ListTunnels: async () => {
      state.tunnels.reverse() // in another order each time, as the service gives them
      const list = state.tunnels.map(t => ({ ...t }))
      const slow = state.slowList
      state.slowList = 0
      await wait(slow)
      return list
    },
    ImportTunnel: async name => {
      await answer('importHere')
      const t = tunnel(`n${++state.count}`, name || 'tunnel-1')
      state.tunnels.push(t)
      return t
    },
    ImportSharedTunnel: async (_page, name) => {
      const { known } = await answer('importAll') // known: the server had this one already
      const t = tunnel(known || `uconf:n${++state.count}`, name || 'tunnel-1')
      if (!known) state.tunnels.push(t)
      return t
    },
    KeepOnlyHere: () => answer('keepOnlyHere'),
    ShareTunnel: async (_page, id) => {
      await answer('share')
      const t = state.tunnels.find(t => t.id === id)
      t.id = `uconf:${id}`
      return { ...t }
    },
    DeleteTunnel: async id => {
      await answer('delete')
      state.tunnels = state.tunnels.filter(t => t.id !== id)
    },
    ConnectTunnel: async id => {
      await answer('connect')
      state.tunnels.find(t => t.id === id).status = 'connected'
    },
    DisconnectTunnel: id => { state.tunnels.find(t => t.id === id).status = 'disconnected' },
  }
  window.go = { main: { App: new Proxy({}, {
    get: (_, name) => async (...args) => {
      calls.push([String(name), ...args])
      return go[name] ? await go[name](...args) : null
    },
  }) } }

  addEventListener('DOMContentLoaded', () => new MutationObserver(() => {
    const text = document.body.innerText.replace(/\s*\n\s*/g, ' | ')
    if (text !== seen.at(-1)) seen.push(text)
  }).observe(document.body, { childList: true, subtree: true, characterData: true }))
})()
