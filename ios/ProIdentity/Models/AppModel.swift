import Foundation
import Observation

/// Top-level app state: which screen is showing, and the session rules.
///  - Device revoked by an admin → wipe everything, back to onboarding.
///  - Session expired → keep server, device and username; sign in again.
@MainActor
@Observable
final class AppModel {
    enum Route: Equatable { case onboarding, signIn, accountSetup, home }

    private(set) var route: Route
    /// Why the sign-in screen is showing (expired session etc.).
    var signInNotice: String?
    /// Shown once on onboarding after a revocation.
    var onboardingNotice: String?

    let connections = ConnectionsModel()
    /// Admin-built dashboards; shown only when there is at least one.
    let dashboards = DashboardModel()
    /// Which servers' own networks this device is on ("Disable VPN on local network").
    let localNetwork = LocalNetworkModel()
    /// The setup wizard, while `route` is `.accountSetup`.
    private(set) var accountSetup: AccountSetupModel?

    init() {
        let s = AppSettings.shared
        if !UserDefaults.standard.bool(forKey: "reset_v1_done") {
            s.resetToRegister()
            UserDefaults.standard.set(true, forKey: "reset_v1_done")
        }
        route = Self.startRoute()

        VPNManager.shared.onStateChanged = { [weak self] id, state in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.connections.tunnelStateChanged(id: id, raw: state)
                self.localNetwork.tunnelStateChanged(active: self.connections.anyTunnelActive)
            }
        }
        connections.localNetwork = localNetwork
        localNetwork.isTunnelActive = { [weak self] in
            self?.connections.anyTunnelActive ?? false
        }
        localNetwork.onAuthFailure = { [weak self] revoked in
            self?.handleAuthFailure(revoked: revoked)
        }
        localNetwork.onSetupRequired = { [weak self] needs in
            self?.requireAccountSetup(needs)
        }
        connections.onAuthFailure = { [weak self] revoked in
            self?.handleAuthFailure(revoked: revoked)
        }
        connections.onSetupRequired = { [weak self] needs in
            self?.requireAccountSetup(needs)
        }
        dashboards.onAuthFailure = { [weak self] revoked in
            self?.handleAuthFailure(revoked: revoked)
        }
        dashboards.onSetupRequired = { [weak self] needs in
            self?.requireAccountSetup(needs)
        }
    }

    private static func startRoute() -> Route {
        let s = AppSettings.shared
        guard s.setupDone else { return .onboarding }
        if s.mode == "managed" && s.token.isEmpty { return .signIn }
        return .home
    }

    var isManaged: Bool { AppSettings.shared.mode == "managed" }

    // MARK: - Transitions

    func setupCompleted() {
        signInNotice = nil
        onboardingNotice = nil
        route = .home
    }

    /// Managed mode without signing in: imported tunnels still work.
    func continueSignedOut() {
        signInNotice = nil
        route = .home
    }

    func showSignIn() {
        route = .signIn
    }

    // MARK: - Account setup

    /// The server requires this account to be set up (own password, 2FA)
    /// before anything else works. Keeps the session and opens the wizard.
    /// `password` is the one typed at sign-in, when there was a sign-in.
    func requireAccountSetup(_ needs: AccountSetup, password: String? = nil) {
        if route == .accountSetup, let current = accountSetup {
            current.update(needs)
            return
        }
        connections.pause()
        localNetwork.clear()
        let model = AccountSetupModel(needs: needs, signInPassword: password ?? "")
        model.onFinished = { [weak self] in self?.accountSetupFinished() }
        model.onSignOut = { [weak self] in
            guard let self else { return }
            Task { await self.signOut() }
        }
        model.onSessionEnded = { [weak self] revoked in
            self?.accountSetup = nil
            self?.handleAuthFailure(revoked: revoked)
        }
        accountSetup = model
        signInNotice = nil
        route = .accountSetup
        // Server sessions can't be kept alive until setup is done.
        Task { await connections.endManagedSessions(notifyServer: false) }
    }

    func accountSetupFinished() {
        accountSetup = nil
        signInNotice = nil
        onboardingNotice = nil
        route = .home
    }

    func signOut() async {
        await connections.endManagedSessions(notifyServer: true)
        if let key = try? ManagedClient.shared.aesKey() {
            try? await ManagedClient.shared.deleteAuthSession(aesKey: key)
        }
        dashboards.clear()
        localNetwork.clear()
        AppSettings.shared.clearSession()
        AppSettings.shared.username = ""
        signInNotice = nil
        accountSetup = nil
        route = .signIn
    }

    func resetAll(notice: String? = nil) {
        connections.teardown()
        dashboards.clear()
        localNetwork.clear()
        AppSettings.shared.wipeAll()
        AppSettings.shared.lastConnection = ""
        VPNManager.shared.wipeStoredConfigs()
        UserDefaults.standard.removeObject(forKey: "managed_sessions")
        onboardingNotice = notice
        signInNotice = nil
        route = .onboarding
    }

    @ObservationIgnored private var endingSession = false

    func handleAuthFailure(revoked: Bool) {
        guard !endingSession else { return }
        endingSession = true
        if revoked {
            resetAll(notice: String(localized: "This device was removed by your administrator. Set it up again to continue."))
            endingSession = false
            return
        }
        AppSettings.shared.clearSession()
        dashboards.reset()
        localNetwork.clear()
        signInNotice = String(localized: "Your session expired. Sign in again to continue.")
        route = .signIn
        Task {
            await connections.endManagedSessions(notifyServer: false)
            endingSession = false
        }
    }
}
