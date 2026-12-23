import Foundation
import Observation

/// Everything Home shows: managed servers, imported tunnels, live state,
/// connect/disconnect (with two-factor), keepalive, polling and stats.
@MainActor
@Observable
final class ConnectionsModel {
    private(set) var servers: [ManagedServer] = []
    private(set) var imported: [WireGuardConfig] = []
    private(set) var tunnelStates: [String: ConnStatus] = [:]
    private(set) var busy: Set<String> = []
    private(set) var failedKey: String?
    private(set) var isRefreshing = false
    private(set) var loadedOnce = false
    private(set) var stats: TunnelStats?
    private(set) var connectedSince: Date?
    /// Whether the user may import their own profiles (always in standalone).
    private(set) var canImport = AppSettings.shared.mode != "managed" || AppSettings.shared.allowPersonalImport
    /// Set while the management server can't be reached.
    private(set) var serverOutage: ServerOutage?
    /// Short, dismissible message for the last failure.
    var message: String?
    /// Short, dismissible good news (the server is back).
    var notice: String?
    var authPrompt: AuthPrompt?
    /// Connect was pressed on a server whose network this device is on:
    /// "You're on the <name> network", Cancel or Connect anyway.
    var localNetworkWarning: Connection?
    /// Connections whose Connect waits for a fresh local network check.
    private(set) var checkingLocal: Set<String> = []

    /// Which servers' networks this device is on (set by AppModel).
    @ObservationIgnored weak var localNetwork: LocalNetworkModel?

    /// Called on an auth failure: `true` = device revoked, `false` = session expired.
    @ObservationIgnored var onAuthFailure: ((Bool) -> Void)?
    /// The server requires the account to be set up first (403 "setup_required").
    @ObservationIgnored var onSetupRequired: ((AccountSetup) -> Void)?

    @ObservationIgnored private var sessions: [String: String] = ConnectionsModel.loadSessions() {
        didSet { UserDefaults.standard.set(sessions, forKey: Self.sessionsKey) }
    }
    @ObservationIgnored private var keepaliveTasks: [String: Task<Void, Never>] = [:]
    @ObservationIgnored private var pollTask: Task<Void, Never>?
    @ObservationIgnored private var statsTask: Task<Void, Never>?
    @ObservationIgnored private var pushTask: Task<Void, Never>?
    @ObservationIgnored private var restored = false
    @ObservationIgnored private var policyCheckedAt: Date?
    @ObservationIgnored private var serverCheckFails = 0
    /// Servers being connected. A second connect would create a second session for one connection.
    @ObservationIgnored private var connecting: Set<String> = []
    /// Disconnect pressed while connecting: taken down as soon as the connect finishes.
    @ObservationIgnored private var cancelledConnects: Set<String> = []

    private static let sessionsKey = "managed_sessions"

    var isManaged: Bool { AppSettings.shared.mode == "managed" }
    var isSignedIn: Bool { !AppSettings.shared.token.isEmpty }

    // MARK: - Derived state

    var connections: [Connection] {
        let serverRows = servers.map { s -> Connection in
            let key = Connection.key(server: s.id)
            let tunnelID = VPNManager.shared.tunnelIDForServer(s.id)
            return Connection(
                id: key, kind: .managed, refID: s.id, name: s.name,
                detail: s.location.isEmpty ? s.subnet : s.location,
                tunnelID: tunnelID, status: status(key: key, tunnelID: tunnelID),
                isLocal: localNetwork?.isLocal(s.id) ?? false,
                isChecking: checkingLocal.contains(key)
            )
        }
        let tunnelRows = imported.map { t -> Connection in
            let key = Connection.key(tunnel: t.id)
            return Connection(
                id: key, kind: .imported, refID: t.id, name: t.name,
                detail: t.iface.addresses.first ?? "",
                tunnelID: t.id, status: status(key: key, tunnelID: t.id)
            )
        }
        return serverRows + tunnelRows
    }

    /// The connection that is up or coming up, if any.
    var active: Connection? {
        let all = connections
        return all.first { $0.status == .connected } ?? all.first { $0.status == .connecting }
    }

    /// Whether any tunnel of this app is up, connecting or going down. The
    /// local network isn't checked then: the results would describe the tunnel.
    var anyTunnelActive: Bool {
        !busy.isEmpty || !connecting.isEmpty
            || tunnelStates.values.contains { $0 == .connected || $0 == .connecting }
            || VPNManager.shared.anyTunnelActive
    }

    /// What the big button acts on: the active one, else the last used, else the first.
    var primary: Connection? {
        let all = connections
        if let a = all.first(where: { $0.isActive }) { return a }
        let last = AppSettings.shared.lastConnection
        return all.first { $0.id == last } ?? all.first
    }

    func connection(id: String) -> Connection? { connections.first { $0.id == id } }

    func config(for connection: Connection) -> WireGuardConfig? {
        guard let tid = connection.tunnelID else { return nil }
        return VPNManager.shared.tunnelConfigs.first { $0.id == tid }
    }

    private func status(key: String, tunnelID: String?) -> ConnStatus {
        if let tid = tunnelID, let s = tunnelStates[tid], s != .disconnected { return s }
        if busy.contains(key) { return .connecting }
        if failedKey == key { return .error }
        return .disconnected
    }

    // MARK: - Lifecycle

    /// Called when Home appears / the app returns to the foreground.
    func start() async {
        reloadImported()
        if !restored {
            restored = true
            await VPNManager.shared.restoreState()
            resumeKeepalives()
        }
        await refresh()
        startLoops()
    }

    /// Called when the app goes to the background.
    func pause() {
        pollTask?.cancel(); pollTask = nil
        statsTask?.cancel(); statsTask = nil
    }

    func tunnelStateChanged(id: String, raw: String) {
        let state = ConnStatus(raw)
        let previous = tunnelStates[id]
        tunnelStates[id] = state
        if state == .connected {
            connectedSince = VPNManager.shared.connectedDate(id: id) ?? Date()
            failedKey = nil
        }
        // The tunnel went down on its own (or from iOS Settings): end the
        // server session so it doesn't linger until it times out.
        if state == .disconnected, previous == .connected,
           let serverID = sessions.first(where: { VPNManager.shared.tunnelIDForServer($0.key) == id })?.key,
           !busy.contains(Connection.key(server: serverID)) {
            Task { await endServerSession(serverID) }
        }
        if active == nil { stats = nil; connectedSince = nil }
    }

    private func startLoops() {
        startPollLoop()
        statsTask?.cancel()
        statsTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.updateStats()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private func startPollLoop() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                let next = await self.checkServer()
                try? await Task.sleep(for: next)
            }
        }
    }

    /// "Retry now" on the outage notice. The result shows in `serverOutage`.
    func checkServerNow() { startPollLoop() }

    private func updateStats() async {
        guard let a = active, a.status == .connected, let tid = a.tunnelID else {
            stats = nil
            return
        }
        connectedSince = VPNManager.shared.connectedDate(id: tid) ?? connectedSince
        if let s = await VPNManager.shared.fetchStats(id: tid) { stats = s }
    }

    // MARK: - Refresh

    func reloadImported() {
        imported = VPNManager.shared.importedConfigs
    }

    func refresh(silently: Bool = false) async {
        reloadImported()
        await refreshPolicy()
        guard isManaged, isSignedIn else {
            servers = []
            loadedOnce = true
            return
        }
        if !silently { isRefreshing = true }
        defer { isRefreshing = false; loadedOnce = true }
        do {
            let key = try ManagedClient.shared.aesKey()
            let raw = try await ManagedClient.shared.listServers(aesKey: key)
            servers = raw.map(ManagedServer.init).filter { !$0.id.isEmpty }
        } catch {
            if handleAuthFailure(error) { return }
            if !silently { message = UserMessage.from(error) }
        }
    }

    /// Server policy (personal imports), at most once a minute.
    private func refreshPolicy() async {
        guard isManaged else { canImport = true; return }
        if let last = policyCheckedAt, Date().timeIntervalSince(last) < 60 { return }
        guard let key = try? ManagedClient.shared.aesKey(),
              let info = try? await ManagedClient.shared.getInfo(aesKey: key) else { return } // offline: keep the last known
        policyCheckedAt = Date()
        let allowed = info["allow_personal_import"] as? Bool ?? true
        AppSettings.shared.allowPersonalImport = allowed
        canImport = allowed
    }

    /// One round of the background check; returns how long to wait until the next.
    /// The first failure is confirmed quickly so a real outage shows within
    /// seconds, while a single lost request doesn't flash a warning. Only an
    /// explicit answer from the server ends a session: an outage never signs
    /// anyone out.
    private func checkServer() async -> Duration {
        guard isManaged, isSignedIn, let key = try? ManagedClient.shared.aesKey() else {
            serverOutage = nil
            await refresh(silently: true)
            return .seconds(10)
        }
        do {
            try await ManagedClient.shared.checkAuth(aesKey: key)
        } catch {
            if Task.isCancelled { return .seconds(10) }
            if handleAuthFailure(error) { return .seconds(10) }
            if ManagedClient.isUnavailable(error) {
                serverCheckFails += 1
                guard serverCheckFails >= 2 else { return .seconds(3) }
                serverDown(httpStatus: ManagedClient.unavailableStatus(error))
                return .seconds(5)
            }
            // The server answered, just not with what we asked for.
        }
        serverCheckFails = 0
        serverUp()
        await refresh(silently: true)
        return .seconds(10)
    }

    private func serverDown(httpStatus: Int) {
        if serverOutage == nil {
            let host = URL(string: AppSettings.shared.serverURL)?.host() ?? AppSettings.shared.serverURL
            serverOutage = ServerOutage(host: host, since: Date(), httpStatus: httpStatus)
            message = nil // the warning says it, and stays up to date
            notice = nil
        } else {
            serverOutage?.httpStatus = httpStatus
        }
    }

    private func serverUp() {
        guard let outage = serverOutage else { return }
        serverOutage = nil
        policyCheckedAt = nil
        notice = String(localized: "Connection to \(outage.host) is back.")
    }

    // MARK: - Connect / disconnect

    /// Connect as pressed by the user: on a server whose own network this
    /// device is on, asks first (`localNetworkWarning`) instead. The check is
    /// made fresh if it's older than 30 seconds, waiting at most ~3 seconds.
    func requestConnect(_ c: Connection) async {
        guard c.kind == .managed, !c.isActive, let localNetwork else {
            await connect(c)
            return
        }
        guard checkingLocal.insert(c.id).inserted else { return }
        await localNetwork.ensureFresh()
        checkingLocal.remove(c.id)
        if localNetwork.isLocal(c.refID) {
            localNetworkWarning = c
            return
        }
        await connect(c)
    }

    func connect(_ c: Connection) async {
        message = nil
        failedKey = nil
        // iOS runs one VPN at a time: hand over cleanly.
        if let current = active, current.id != c.id { await disconnect(current) }
        switch c.kind {
        case .managed:
            await connectServer(id: c.refID, name: c.name)
        case .imported:
            busy.insert(c.id)
            defer { busy.remove(c.id) }
            do {
                try await VPNManager.shared.connectTunnel(id: c.refID)
                AppSettings.shared.lastConnection = c.id
            } catch {
                fail(c.id, error)
            }
        }
    }

    func disconnect(_ c: Connection) async {
        switch c.kind {
        case .managed:
            // Still coming up. Forgetting the config now would leave the tunnel
            // starting with nothing that knows about it: up on the device, while
            // the app says "not connected". Take it down when it's up instead.
            if connecting.contains(c.id) {
                cancelledConnects.insert(c.id)
                return
            }
            busy.insert(c.id)
            defer { busy.remove(c.id) }
            await endServerSession(c.refID)
        case .imported:
            VPNManager.shared.disconnectTunnel(id: c.refID)
        }
    }

    private func connectServer(id: String, name: String, totp: String = "", pushAuthID: String = "") async {
        let key = Connection.key(server: id)
        guard connecting.insert(key).inserted else { return }
        busy.insert(key)
        defer {
            busy.remove(key)
            connecting.remove(key)
            cancelledConnects.remove(key)
        }
        do {
            try await startServerSession(serverID: id, serverName: name, totp: totp, pushAuthID: pushAuthID)
            AppSettings.shared.lastConnection = key
            pushTask?.cancel()
            authPrompt = nil
            if cancelledConnects.contains(key) { await endServerSession(id) }
        } catch ConnectError.requirePushAuth {
            if authPrompt == nil {
                authPrompt = AuthPrompt(serverID: id, serverName: name, method: .push)
                startPush()
            } else {
                authPrompt?.submitting = false
            }
        } catch ConnectError.requireTotp {
            if authPrompt == nil {
                authPrompt = AuthPrompt(serverID: id, serverName: name, method: .code)
            } else {
                // A code was sent and rejected.
                authPrompt?.submitting = false
                authPrompt?.code = ""
                authPrompt?.error = String(localized: "That code didn't work. Check your authenticator and try again.")
            }
        } catch {
            if handleAuthFailure(error) { return }
            if authPrompt != nil {
                authPrompt?.submitting = false
                if case APIError.requestFailed(let status, _) = error, status == 401, !totp.isEmpty {
                    // A code was sent and rejected.
                    authPrompt?.code = ""
                    authPrompt?.error = String(localized: "That code didn't work. Check your authenticator and try again.")
                } else {
                    authPrompt?.error = UserMessage.from(error)
                }
            } else {
                fail(key, error)
            }
        }
    }

    private func startServerSession(serverID: String, serverName: String, totp: String, pushAuthID: String) async throws {
        let key = try ManagedClient.shared.aesKey()
        let (wgPriv, wgPub) = DeviceCrypto.shared.generateKeyPair()
        let resp = try await ManagedClient.shared.createSession(
            serverID: serverID, clientPublicKey: wgPub, totpCode: totp, pushAuthID: pushAuthID, aesKey: key
        )
        if resp["require_totp"] as? Bool == true {
            throw resp["push_auth_enabled"] as? Bool == true ? ConnectError.requirePushAuth : ConnectError.requireTotp
        }
        guard let wgConfig = resp["wg_config"] as? String else {
            throw APIError.serverError(String(localized: "The server didn't send a configuration."))
        }
        guard let sessionID = resp["session_id"] as? String else {
            throw APIError.serverError(String(localized: "The server didn't start a session."))
        }
        let config = Self.injectPrivateKey(config: wgConfig, privateKey: wgPriv)
        let endpoints = (resp["endpoints"] as? [[String: Any]] ?? []).compactMap(EndpointCandidate.init)
        do {
            try await connectEndpointCandidates(name: serverName, configContent: config, serverID: serverID, endpoints: endpoints)
        } catch {
            await ManagedClient.shared.deleteSession(sessionID: sessionID, aesKey: key)
            throw error
        }
        sessions[serverID] = sessionID
        startKeepalive(serverID: serverID)
    }

    private func endServerSession(_ serverID: String) async {
        if let tunnelID = VPNManager.shared.tunnelIDForServer(serverID) {
            VPNManager.shared.disconnectTunnel(id: tunnelID)
        }
        keepaliveTasks.removeValue(forKey: serverID)?.cancel()
        // One-time config: its keys are gone with the session.
        VPNManager.shared.forgetManagedTunnel(serverID: serverID)
        if let sid = sessions.removeValue(forKey: serverID), let key = try? ManagedClient.shared.aesKey() {
            await ManagedClient.shared.deleteSession(sessionID: sid, aesKey: key)
        }
    }

    private func fail(_ key: String, _ error: Error) {
        failedKey = key
        message = UserMessage.from(error)
    }

    // MARK: - Two-factor prompt

    func submitCode() async {
        guard var prompt = authPrompt else { return }
        let code = prompt.code.filter(\.isNumber)
        guard code.count == 6 else {
            authPrompt?.error = String(localized: "Enter the 6-digit code.")
            return
        }
        prompt.submitting = true
        prompt.error = nil
        authPrompt = prompt
        await connectServer(id: prompt.serverID, name: prompt.serverName, totp: code)
    }

    func startPush() {
        guard let prompt = authPrompt else { return }
        pushTask?.cancel()
        authPrompt?.method = .push
        authPrompt?.push = .pending
        authPrompt?.error = nil
        pushTask = Task { [weak self] in
            do {
                let key = try ManagedClient.shared.aesKey()
                let resp = try await ManagedClient.shared.createPushAuth(context: "Connect to \(prompt.serverName)", aesKey: key)
                guard let requestID = resp["request_id"] as? String else {
                    throw APIError.serverError(String(localized: "Push approval isn't available right now."))
                }
                let deadline = Date().addingTimeInterval(180)
                while !Task.isCancelled {
                    try await Task.sleep(for: .seconds(2))
                    guard !Task.isCancelled, let self else { return }
                    var state = PushState.expired
                    if Date() < deadline {
                        state = PushState(try await ManagedClient.shared.pollPushStatus(requestID: requestID))
                    }
                    guard !Task.isCancelled, self.authPrompt?.serverID == prompt.serverID else { return }
                    self.authPrompt?.push = state
                    if state == .approved {
                        self.authPrompt?.submitting = true
                        await self.connectServer(id: prompt.serverID, name: prompt.serverName, pushAuthID: requestID)
                        return
                    }
                    if state != .pending { return }
                }
            } catch is CancellationError {
                return
            } catch {
                guard let self, !Task.isCancelled else { return }
                if self.handleAuthFailure(error) { return }
                self.authPrompt?.push = .idle
                self.authPrompt?.error = UserMessage.from(error)
            }
        }
    }

    func useCode() {
        pushTask?.cancel()
        authPrompt?.method = .code
        authPrompt?.error = nil
    }

    func dismissAuth() {
        pushTask?.cancel()
        authPrompt = nil
    }

    // MARK: - Imported tunnels

    @discardableResult
    func importConfig(name: String, content: String) throws -> String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let base = trimmed.isEmpty ? String(localized: "Imported tunnel") : trimmed
        let taken = Set(imported.map(\.name))
        var finalName = base
        var n = 2
        while taken.contains(finalName) { finalName = "\(base) \(n)"; n += 1 }
        let dict = try VPNManager.shared.importTunnel(name: finalName, configContent: content)
        reloadImported()
        let id = dict["id"] as? String ?? ""
        return Connection.key(tunnel: id)
    }

    func deleteImported(_ c: Connection) async {
        guard c.kind == .imported else { return }
        if c.isActive { VPNManager.shared.disconnectTunnel(id: c.refID) }
        do {
            try await VPNManager.shared.deleteTunnel(id: c.refID)
        } catch {
            message = UserMessage.from(error)
        }
        tunnelStates.removeValue(forKey: c.refID)
        if AppSettings.shared.lastConnection == c.id { AppSettings.shared.lastConnection = "" }
        reloadImported()
    }

    // MARK: - Sessions & keepalive

    private func startKeepalive(serverID: String) {
        keepaliveTasks[serverID]?.cancel()
        keepaliveTasks[serverID] = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(25))
                guard let self, !Task.isCancelled,
                      let sid = self.sessions[serverID],
                      let key = try? ManagedClient.shared.aesKey() else { return }
                do {
                    try await ManagedClient.shared.keepalive(sessionID: sid, aesKey: key)
                } catch {
                    // A dropped network is fine; retry on the next tick. Only the
                    // server saying the session is gone ends the tunnel.
                    if self.handleAuthFailure(error) { return }
                    if case APIError.requestFailed(let status, _) = error, status == 404 {
                        await self.endServerSession(serverID)
                        self.message = String(localized: "The server ended this VPN session. Connect again.")
                        return
                    }
                }
            }
        }
    }

    /// After a relaunch, keep sessions whose tunnel is still up alive and
    /// close the ones whose tunnel is gone.
    private func resumeKeepalives() {
        for (serverID, sessionID) in sessions {
            let tid = VPNManager.shared.tunnelIDForServer(serverID)
            if let tid, VPNManager.shared.status(id: tid) == "connected" {
                startKeepalive(serverID: serverID)
            } else {
                sessions.removeValue(forKey: serverID)
                VPNManager.shared.forgetManagedTunnel(serverID: serverID)
                if let key = try? ManagedClient.shared.aesKey() {
                    Task { await ManagedClient.shared.deleteSession(sessionID: sessionID, aesKey: key) }
                }
            }
        }
    }

    /// Sign-out / expiry: close sessions, remove server tunnels, keep imported ones.
    func endManagedSessions(notifyServer: Bool) async {
        pushTask?.cancel()
        authPrompt = nil
        localNetworkWarning = nil
        keepaliveTasks.values.forEach { $0.cancel() }
        keepaliveTasks.removeAll()
        if notifyServer, let key = try? ManagedClient.shared.aesKey() {
            for sid in sessions.values {
                await ManagedClient.shared.deleteSession(sessionID: sid, aesKey: key)
            }
        }
        sessions.removeAll()
        await VPNManager.shared.removeManagedTunnels()
        servers = []
        serverOutage = nil
        failedKey = nil
        if AppSettings.shared.lastConnection.hasPrefix("server:") { AppSettings.shared.lastConnection = "" }
    }

    /// Full reset: forget everything in memory.
    func teardown() {
        pause()
        pushTask?.cancel()
        keepaliveTasks.values.forEach { $0.cancel() }
        keepaliveTasks.removeAll()
        sessions.removeAll()
        servers = []
        serverOutage = nil
        imported = []
        tunnelStates = [:]
        busy = []
        failedKey = nil
        message = nil
        notice = nil
        authPrompt = nil
        localNetworkWarning = nil
        checkingLocal = []
        stats = nil
        connectedSince = nil
        loadedOnce = false
        restored = false
    }

    @discardableResult
    private func handleAuthFailure(_ error: Error) -> Bool {
        switch error {
        case APIError.deviceRevoked:
            onAuthFailure?(true)
            return true
        case APIError.authInvalid:
            onAuthFailure?(false)
            return true
        case APIError.setupRequired(let needs):
            // Not a sign-out: the session stays, the setup wizard opens.
            onSetupRequired?(needs)
            return true
        default:
            return false
        }
    }

    // MARK: - Config helpers

    private func connectEndpointCandidates(name: String, configContent: String, serverID: String, endpoints: [EndpointCandidate]) async throws {
        var lastError: Error?
        for candidate in Self.endpointConfigs(base: configContent, endpoints: endpoints) {
            do {
                let cfg = try VPNManager.shared.importManagedTunnel(name: name, configContent: candidate, serverID: serverID)
                try await VPNManager.shared.connectTunnel(id: cfg.id)
                return
            } catch {
                lastError = error
            }
        }
        VPNManager.shared.forgetManagedTunnel(serverID: serverID)
        throw lastError ?? APIError.serverError(String(localized: "None of the server's endpoints could be reached."))
    }

    private static func injectPrivateKey(config: String, privateKey: String) -> String {
        var lines = config.components(separatedBy: "\n")
        var inInterface = false
        var privKeyIndex = -1
        var interfaceIndex = -1
        for (i, line) in lines.enumerated() {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.lowercased() == "[interface]" { inInterface = true; interfaceIndex = i }
            else if t.hasPrefix("[") && i != interfaceIndex { inInterface = false }
            if inInterface && t.lowercased().hasPrefix("privatekey") { privKeyIndex = i; break }
        }
        if privKeyIndex >= 0 { lines[privKeyIndex] = "PrivateKey = \(privateKey)" }
        else if interfaceIndex >= 0 { lines.insert("PrivateKey = \(privateKey)", at: interfaceIndex + 1) }
        return lines.joined(separator: "\n")
    }

    private static func endpointConfigs(base: String, endpoints: [EndpointCandidate]) -> [String] {
        var seen = Set<String>()
        let configs = endpoints.compactMap { ep -> String? in
            let endpoint = ep.wireGuardEndpoint
            guard !endpoint.isEmpty, seen.insert(endpoint).inserted else { return nil }
            return replaceEndpoint(config: base, endpoint: endpoint)
        }
        return configs.isEmpty ? [base] : configs
    }

    private static func replaceEndpoint(config: String, endpoint: String) -> String {
        var lines = config.components(separatedBy: "\n")
        for (i, line) in lines.enumerated()
        where line.trimmingCharacters(in: .whitespaces).lowercased().hasPrefix("endpoint") {
            lines[i] = "Endpoint = \(endpoint)"
            return lines.joined(separator: "\n")
        }
        return config
    }

    private static func loadSessions() -> [String: String] {
        UserDefaults.standard.dictionary(forKey: sessionsKey) as? [String: String] ?? [:]
    }
}
