import SwiftUI

/// Home after sign-in: Connections, plus a Dashboard tab when the
/// administrator assigned at least one dashboard. Without one there is no
/// tab bar at all and Connections looks exactly as before.
struct MainView: View {
    enum MainTab: Hashable { case connections, dashboard }

    @Environment(AppModel.self) private var app
    @Environment(\.scenePhase) private var scenePhase
    @State private var tab: MainTab = .connections

    private var model: ConnectionsModel { app.connections }
    private var hasDashboards: Bool { !app.dashboards.isEmpty }

    var body: some View {
        TabView(selection: $tab) {
            HomeView()
                .tabItem { Label("Connections", systemImage: "network") }
                .tag(MainTab.connections)
            if hasDashboards {
                DashboardView()
                    .tabItem { Label("Dashboard", systemImage: "square.grid.2x2") }
                    .tag(MainTab.dashboard)
            }
        }
        .tint(Brand.primary)
        .sheet(item: authPromptBinding) { _ in
            AuthPromptSheet(model: model)
        }
        // "You're on the <server> network": Connect pressed where the VPN isn't needed.
        .alert(localWarningTitle, isPresented: localWarningShown, presenting: model.localNetworkWarning) { connection in
            Button("Cancel", role: .cancel) {}
            Button("Connect anyway") {
                Task { await model.connect(connection) }
            }
        } message: { connection in
            Text(String(localized: "The VPN isn't needed here: \(connection.name)'s resources are reachable directly."))
        }
        .task {
            await model.start()
            // After the tunnel state is known: never check through a tunnel.
            app.localNetwork.start()
        }
        .task { await app.dashboards.refresh() }
        .onChange(of: scenePhase) { _, phase in
            switch phase {
            case .active:
                Task {
                    await model.start()
                    app.localNetwork.start()
                }
                Task { await app.dashboards.refresh() }
            case .background:
                model.pause()
                app.localNetwork.pause()
            default:
                break
            }
        }
        .onChange(of: hasDashboards) { _, has in
            if !has { tab = .connections }
        }
    }

    private var localWarningTitle: String {
        guard let connection = model.localNetworkWarning else { return "" }
        return String(localized: "You're on the \(connection.name) network")
    }

    private var localWarningShown: Binding<Bool> {
        Binding(
            get: { model.localNetworkWarning != nil },
            set: { if !$0 { model.localNetworkWarning = nil } }
        )
    }

    private var authPromptBinding: Binding<AuthPrompt?> {
        Binding(
            get: { model.authPrompt },
            set: { if $0 == nil { model.dismissAuth() } }
        )
    }
}
