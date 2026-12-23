import Foundation
import Network
import Observation

/// Which VPN servers' own networks this device is on right now, so Connect can
/// say the VPN isn't needed and dashboard tiles can open without it.
///
/// Checked after sign-in and app start, every 3 minutes in the foreground,
/// when the network changes and after a tunnel goes down; never while a
/// tunnel of this app is up or connecting (then nothing is local).
@MainActor
@Observable
final class LocalNetworkModel {
    /// Servers whose network this device is on.
    private(set) var localServerIDs: Set<String> = []

    /// Whether a tunnel of this app is up, connecting or going down.
    @ObservationIgnored var isTunnelActive: () -> Bool = { false }
    @ObservationIgnored var onAuthFailure: ((Bool) -> Void)?
    @ObservationIgnored var onSetupRequired: ((AccountSetup) -> Void)?

    /// When `localServerIDs` was last worked out (nil: needs a fresh check).
    @ObservationIgnored private var checkedAt: Date?
    /// The last reply, for when the server can't be asked.
    @ObservationIgnored private var lastRules: [LocalNetworkRule]?
    @ObservationIgnored private var checkTask: Task<Void, Never>?
    @ObservationIgnored private var checkID = UUID()
    @ObservationIgnored private var checkAgain = false
    @ObservationIgnored private var loopTask: Task<Void, Never>?
    @ObservationIgnored private var delayedCheck: Task<Void, Never>?
    @ObservationIgnored private var monitor: NWPathMonitor?
    @ObservationIgnored private var skipFirstPath = true
    /// Bumped whenever a tunnel comes up: a check that saw it change is dropped.
    @ObservationIgnored private var tunnelEpoch = 0
    @ObservationIgnored private var tunnelWasActive = false

    private static let interval: Duration = .seconds(180)
    private static let freshFor: TimeInterval = 30

    func isLocal(_ serverID: String) -> Bool {
        localServerIDs.contains(serverID)
    }

    // MARK: Lifecycle

    /// The app is in the foreground and signed in (or just signed in):
    /// check now, then every 3 minutes and on network changes.
    func start() {
        guard loopTask == nil else { return }
        startMonitor()
        loopTask = Task { [weak self] in
            while !Task.isCancelled {
                self?.check()
                try? await Task.sleep(for: LocalNetworkModel.interval)
            }
        }
    }

    /// The app went to the background.
    func pause() {
        loopTask?.cancel(); loopTask = nil
        delayedCheck?.cancel(); delayedCheck = nil
        monitor?.cancel(); monitor = nil
        // Whatever is known may be stale by the time the app is back.
        checkedAt = nil
    }

    /// Signed out, session ended or device reset.
    func clear() {
        pause()
        checkTask?.cancel(); checkTask = nil
        checkID = UUID()
        checkAgain = false
        localServerIDs = []
        lastRules = nil
        tunnelWasActive = false
    }

    /// Called on every tunnel state change.
    func tunnelStateChanged(active: Bool) {
        if active {
            tunnelEpoch &+= 1
            localServerIDs = []
            checkedAt = nil
        } else if tunnelWasActive {
            // Give the routes a moment to settle before looking.
            scheduleCheck(after: .seconds(2))
        }
        tunnelWasActive = active
    }

    // MARK: Checking

    /// Starts a check, or another one right after the one running.
    func check() {
        if checkTask != nil {
            checkAgain = true
            return
        }
        delayedCheck?.cancel(); delayedCheck = nil
        let id = UUID()
        checkID = id
        checkTask = Task { [weak self] in
            guard let self else { return }
            repeat {
                self.checkAgain = false
                await self.evaluate()
            } while self.checkAgain && !Task.isCancelled && self.checkID == id
            if self.checkID == id { self.checkTask = nil }
        }
    }

    /// Before acting on Connect or a needs-VPN tile: makes sure the result is
    /// at most 30 seconds old, waiting at most `maxWait` for a check.
    func ensureFresh(maxWait: TimeInterval = 3) async {
        if isTunnelActive() {
            localServerIDs = []
            return
        }
        if checkTask == nil, let at = checkedAt, Date().timeIntervalSince(at) < Self.freshFor { return }
        if checkTask == nil { check() }
        let deadline = Date().addingTimeInterval(maxWait)
        while checkTask != nil, Date() < deadline, !Task.isCancelled {
            try? await Task.sleep(for: .milliseconds(100))
        }
    }

    private func scheduleCheck(after delay: Duration) {
        // Only while the app is in the foreground.
        guard loopTask != nil else { return }
        delayedCheck?.cancel()
        delayedCheck = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled else { return }
            self?.check()
        }
    }

    private func startMonitor() {
        guard monitor == nil else { return }
        let monitor = NWPathMonitor()
        skipFirstPath = true
        monitor.pathUpdateHandler = { [weak self] _ in
            Task { @MainActor [weak self] in self?.networkChanged() }
        }
        monitor.start(queue: DispatchQueue(label: "com.proidentity.access.local-network-path"))
        self.monitor = monitor
    }

    private func networkChanged() {
        // The first update only reports the network as it is (start() checks).
        if skipFirstPath {
            skipFirstPath = false
            return
        }
        checkedAt = nil
        // Wait for the new network to settle (address, routes).
        scheduleCheck(after: .seconds(1.5))
    }

    private func evaluate() async {
        let s = AppSettings.shared
        guard s.mode == "managed", !s.token.isEmpty else {
            localServerIDs = []
            lastRules = nil
            checkedAt = Date()
            return
        }
        guard !isTunnelActive() else {
            localServerIDs = []
            return
        }
        let epoch = tunnelEpoch
        let token = s.token

        var rules: [LocalNetworkRule] = []
        do {
            let key = try ManagedClient.shared.aesKey()
            let data = try await ManagedClient.shared.localNetwork(aesKey: key)
            rules = try JSONDecoder().decode(LocalNetworkReply.self, from: data).servers
            lastRules = rules
        } catch {
            if Self.isCancellation(error) { return }
            if handleAuthFailure(error) {
                localServerIDs = []
                return
            }
            if Self.isMissingEndpoint(error) {
                // An older server: none of its servers has it on.
                rules = []
                lastRules = []
            } else {
                // Offline or server down: the device's own checks still count,
                // the public-address one fails (when in doubt, offer the VPN).
                rules = (lastRules ?? []).map(\.withoutServer)
            }
        }

        // Signed out or switched account while the request ran.
        guard AppSettings.shared.token == token, !AppSettings.shared.token.isEmpty else { return }
        guard !isTunnelActive(), epoch == tunnelEpoch else {
            localServerIDs = []
            return
        }

        let addresses = DeviceInterfaces.addresses()
        let local = await LocalNetworkEvaluator.localServers(
            rules: rules,
            interfaceAddresses: addresses,
            tunnelActive: isTunnelActive(),
            probe: { target in await TCPProbe.check(target) }
        )

        // A tunnel came up while checking: the result may describe it.
        guard !isTunnelActive(), epoch == tunnelEpoch else {
            localServerIDs = []
            checkedAt = nil
            return
        }
        guard AppSettings.shared.token == token else { return }
        if local != localServerIDs { localServerIDs = local }
        checkedAt = Date()
    }

    // MARK: Errors

    private func handleAuthFailure(_ error: Error) -> Bool {
        switch error {
        case APIError.deviceRevoked:
            onAuthFailure?(true)
            return true
        case APIError.authInvalid:
            onAuthFailure?(false)
            return true
        case APIError.setupRequired(let needs):
            onSetupRequired?(needs)
            return true
        default:
            return false
        }
    }

    private static func isCancellation(_ error: Error) -> Bool {
        if error is CancellationError { return true }
        if let urlError = error as? URLError, urlError.code == .cancelled { return true }
        return false
    }

    /// Servers from before this feature answer 404 (or 405).
    private static func isMissingEndpoint(_ error: Error) -> Bool {
        switch error {
        case APIError.unavailable(let status), APIError.requestFailed(let status, _):
            return status == 404 || status == 405
        default:
            return false
        }
    }
}
