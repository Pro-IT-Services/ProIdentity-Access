import SwiftUI
import UIKit

/// The dashboards the administrator assigned: tiles (links, desktop-only
/// launchers), headings and notes, then sections for the VPN resources and
/// bundles this person reaches. Shown as a tab only when there is one.
struct DashboardView: View {
    @Environment(AppModel.self) private var app
    @Environment(\.openURL) private var openURL

    /// "Connect to <server> first?" for a tile that needs the VPN.
    @State private var vpnRequest: VPNRequest?
    /// Title of a VPN tile that no server of this person gives access to.
    @State private var noServerTitle: String?
    /// A tile waiting for its VPN connection to come up.
    @State private var pending: PendingOpen?
    @State private var openFailure: String?
    /// A needs-VPN tile waiting for a fresh local network check.
    @State private var checkingTile: String?

    private var model: DashboardModel { app.dashboards }
    private var connections: ConnectionsModel { app.connections }

    private let columns = [GridItem(.adaptive(minimum: 150), spacing: 12, alignment: .top)]

    var body: some View {
        NavigationStack {
            content
                .navigationTitle(model.current?.name ?? String(localized: "Dashboard"))
                .navigationBarTitleDisplayMode(.inline)
        }
        .tint(Brand.primary)
        .task {
            // When shown, then every few minutes while it stays on screen.
            while !Task.isCancelled {
                await model.refresh()
                try? await Task.sleep(for: .seconds(180))
            }
        }
        .onChange(of: pendingStatus) { _, status in
            settlePending(status)
        }
        .onChange(of: connections.authPrompt == nil) { _, closed in
            if closed { settleSoon() }
        }
        .alert(vpnAlertTitle, isPresented: vpnAlertShown, presenting: vpnRequest) { request in
            ForEach(request.servers) { server in
                Button(request.servers.count == 1
                       ? String(localized: "Connect")
                       : String(localized: "Connect to \(server.name)")) {
                    connect(request, to: server)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: { request in
            Text(vpnAlertMessage(request))
        }
        .alert("No VPN server for this link", isPresented: noServerShown) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(String(localized: "\(noServerTitle ?? "") needs a VPN connection, but none of your servers gives access to it. Contact your administrator."))
        }
        .alert("Couldn't open this link", isPresented: openFailureShown) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(openFailure ?? "")
        }
    }

    // MARK: Content

    private var content: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 12) {
                notices
                if model.dashboards.count > 1 {
                    switcher
                }
                if let dashboard = model.current {
                    if !dashboard.description.isEmpty {
                        Text(dashboard.description)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 4)
                    }
                    if dashboard.isEmpty {
                        ContentUnavailableView("Nothing here yet", systemImage: "square.grid.2x2")
                            .padding(.top, 24)
                    } else {
                        blocks(DashboardBlock.build(dashboard.items))
                        ForEach(dashboard.sections.filter { !$0.items.isEmpty }) { section in
                            sectionHeader(section.name)
                            blocks(DashboardBlock.build(section.items))
                        }
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .frame(maxWidth: 820)
            .frame(maxWidth: .infinity)
        }
        .refreshable { await model.refresh() }
        .background(Brand.background.ignoresSafeArea())
    }

    @ViewBuilder
    private var notices: some View {
        if model.isStale {
            NoticeCard(tone: .warning, title: String(localized: "This may be out of date"), message: staleMessage)
        }
        if let pending {
            NoticeCard(
                tone: .info,
                title: String(localized: "Connecting to \(pending.serverName)…"),
                message: String(localized: "The link opens once the connection is up.")
            )
        }
        if let message = connections.message {
            NoticeCard(tone: .error, title: message, onDismiss: { connections.message = nil })
        }
    }

    private var staleMessage: String {
        if let date = model.lastUpdated {
            let saved = date.formatted(date: .abbreviated, time: .shortened)
            return String(localized: "The server can't be reached, so this is the copy saved \(saved). It updates when the server is back.")
        }
        return String(localized: "The server can't be reached, so this is a saved copy. It updates when the server is back.")
    }

    @ViewBuilder
    private var switcher: some View {
        let selection = Binding<String>(
            get: { model.current?.id ?? "" },
            set: { model.select($0) }
        )
        if model.dashboards.count <= 3 {
            Picker("Dashboard", selection: selection) {
                ForEach(model.dashboards) { dashboard in
                    Text(dashboard.name).tag(dashboard.id)
                }
            }
            .pickerStyle(.segmented)
        } else {
            Picker("Dashboard", selection: selection) {
                ForEach(model.dashboards) { dashboard in
                    Text(dashboard.name).tag(dashboard.id)
                }
            }
            .pickerStyle(.menu)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func blocks(_ list: [DashboardBlock]) -> some View {
        ForEach(list) { block in
            switch block {
            case .heading(let item):
                heading(item.title)
            case .note(let item):
                DashboardNote(item: item)
            case .tiles(let items):
                LazyVGrid(columns: columns, alignment: .leading, spacing: 12) {
                    ForEach(items) { item in
                        DashboardTile(item: item, image: model.image(for: item),
                                      checking: checkingTile == item.id) { tap(item) }
                    }
                }
            }
        }
    }

    /// A heading inside the item list.
    private func heading(_ title: String) -> some View {
        Text(title)
            .font(.headline)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 8)
            .padding(.leading, 4)
            .accessibilityAddTraits(.isHeader)
    }

    /// A resource or bundle section, styled like the sections on Home.
    private func sectionHeader(_ title: String) -> some View {
        Text(title)
            .font(.footnote.weight(.semibold))
            .foregroundStyle(.secondary)
            .textCase(.uppercase)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 12)
            .padding(.leading, 4)
            .accessibilityAddTraits(.isHeader)
    }

    // MARK: Opening tiles

    private func tap(_ item: DashboardItem) {
        // Launchers open on a computer only; their tiles are disabled here.
        guard item.kind == .link else { return }
        guard let url = DashboardLinks.safeURL(item.url) else {
            openFailure = String(localized: "This link can't be opened on this device.")
            return
        }
        guard item.needsVPN else {
            open(url)
            return
        }
        if item.serverIDs.isEmpty {
            noServerTitle = item.title
            return
        }
        if item.serverIDs.contains(where: isConnected) {
            open(url)
            return
        }
        guard checkingTile == nil else { return }
        // On the network of one of its servers the VPN isn't needed: open it
        // directly. The check is made fresh first if it's older than 30 s.
        checkingTile = item.id
        Task { @MainActor in
            await app.localNetwork.ensureFresh()
            checkingTile = nil
            if item.serverIDs.contains(where: isConnected)
                || item.serverIDs.contains(where: { app.localNetwork.isLocal($0) }) {
                open(url)
                return
            }
            var seen = Set<String>()
            let choices = item.serverIDs
                .filter { seen.insert($0).inserted }
                .map { ServerChoice(id: $0, name: serverName($0)) }
            vpnRequest = VPNRequest(title: item.title, url: url, servers: choices)
        }
    }

    /// Opens outside the app: the browser, Mail or Phone.
    private func open(_ url: URL) {
        guard DashboardLinks.isAllowed(url) else {
            openFailure = String(localized: "This link can't be opened on this device.")
            return
        }
        openURL(url) { accepted in
            if !accepted {
                openFailure = String(localized: "No app on this device can open this link.")
            }
        }
    }

    private func isConnected(_ serverID: String) -> Bool {
        connections.connection(id: Connection.key(server: serverID))?.status == .connected
    }

    private func serverName(_ serverID: String) -> String {
        model.serverName(serverID)
            ?? connections.connection(id: Connection.key(server: serverID))?.name
            ?? String(localized: "VPN server")
    }

    // MARK: Connect first

    private var vpnAlertShown: Binding<Bool> {
        Binding(get: { vpnRequest != nil }, set: { if !$0 { vpnRequest = nil } })
    }

    private var noServerShown: Binding<Bool> {
        Binding(get: { noServerTitle != nil }, set: { if !$0 { noServerTitle = nil } })
    }

    private var openFailureShown: Binding<Bool> {
        Binding(get: { openFailure != nil }, set: { if !$0 { openFailure = nil } })
    }

    private var vpnAlertTitle: String {
        guard let request = vpnRequest, let first = request.servers.first else { return "" }
        if request.servers.count == 1 {
            return String(localized: "Connect to \(first.name) first?")
        }
        return String(localized: "Connect to a VPN server first?")
    }

    private func vpnAlertMessage(_ request: VPNRequest) -> String {
        var parts = [request.servers.count == 1
                     ? String(localized: "\(request.title) is reachable only over the VPN.")
                     : String(localized: "\(request.title) is reachable over any of these VPN servers. Choose one to connect.")]
        // iOS runs one VPN at a time: connecting ends the current one.
        if let active = connections.active,
           !request.servers.contains(where: { Connection.key(server: $0.id) == active.id }) {
            parts.append(String(localized: "This disconnects \(active.name)."))
        }
        return parts.joined(separator: " ")
    }

    /// Connects through the usual flow (with its code or push prompt), then
    /// opens the tile once the connection is up.
    private func connect(_ request: VPNRequest, to server: ServerChoice) {
        Task { @MainActor in
            let key = Connection.key(server: server.id)
            var found = connections.connection(id: key)
            if found == nil {
                await connections.refresh(silently: true)
                found = connections.connection(id: key)
            }
            guard let connection = found else {
                openFailure = String(localized: "\(server.name) isn't among your connections. Pull down on Connections to refresh, or contact your administrator.")
                return
            }
            if connection.status == .connected {
                open(request.url)
                return
            }
            pending = PendingOpen(serverKey: key, serverName: server.name, url: request.url)
            await connections.connect(connection)
            // No prompt to wait for: it either came up or failed.
            if connections.authPrompt == nil { settleSoon() }
        }
    }

    private var pendingStatus: ConnStatus? {
        guard let pending else { return nil }
        return connections.connection(id: pending.serverKey)?.status
    }

    private func settlePending(_ status: ConnStatus?) {
        guard let current = pending else { return }
        switch status {
        case .connected?:
            pending = nil
            // Only for the tap that asked, not a connection made much later.
            guard Date().timeIntervalSince(current.started) < 300 else { return }
            Task { @MainActor in
                // Give the new routes a moment before the browser asks for the page.
                try? await Task.sleep(for: .milliseconds(600))
                open(current.url)
            }
        case .error?:
            pending = nil
        default:
            break
        }
    }

    /// After the prompt closed or the connect call returned: drop the pending
    /// tile unless its connection is up or still coming up.
    private func settleSoon() {
        guard let id = pending?.id else { return }
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(2))
            guard let current = pending, current.id == id else { return }
            let status = connections.connection(id: current.serverKey)?.status
            if status == .connected {
                settlePending(status)
            } else if status != .connecting, connections.authPrompt == nil {
                pending = nil
            }
        }
    }
}

private struct ServerChoice: Identifiable {
    let id: String
    let name: String
}

private struct VPNRequest {
    let title: String
    let url: URL
    let servers: [ServerChoice]
}

private struct PendingOpen {
    let id = UUID()
    let serverKey: String
    let serverName: String
    let url: URL
    let started = Date()
}

// MARK: - Tile

private struct DashboardTile: View {
    let item: DashboardItem
    let image: UIImage?
    /// Checking the local network before opening.
    var checking = false
    let action: () -> Void

    private var isLaunch: Bool { item.kind == .launch }
    private var tint: Color { DashboardStyle.color(item.color) }

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top, spacing: 8) {
                    picture
                    Spacer(minLength: 0)
                    if checking {
                        ProgressView()
                            .controlSize(.mini)
                            .frame(width: 22, height: 22)
                    } else if item.needsVPN && !isLaunch {
                        Image(systemName: "lock.fill")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(Brand.muted)
                            .padding(6)
                            .background(Brand.surfaceHigh, in: Circle())
                    }
                }
                VStack(alignment: .leading, spacing: 3) {
                    Text(item.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)
                    if isLaunch {
                        Label("Opens on a computer", systemImage: "desktopcomputer")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    } else if !item.description.isEmpty {
                        Text(item.description)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                            .multilineTextAlignment(.leading)
                    }
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, minHeight: 112, alignment: .topLeading)
            .card(radius: 16)
            .contentShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        }
        .buttonStyle(.plain)
        .disabled(isLaunch)
        .opacity(isLaunch ? 0.55 : 1)
        .accessibilityLabel(accessibilityText)
    }

    private var picture: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                // Uploaded logos sit on a light plate, so dark logos show in dark mode too.
                .fill(image == nil ? tint.opacity(0.14) : Color.white.opacity(0.92))
            if let image {
                Image(uiImage: image)
                    .resizable()
                    .interpolation(.high)
                    .scaledToFit()
                    .padding(4)
            } else {
                Image(systemName: DashboardStyle.symbol(for: item))
                    .font(.system(size: 18, weight: .medium))
                    .foregroundStyle(tint)
            }
        }
        .frame(width: 40, height: 40)
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay {
            if image != nil {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.12), lineWidth: 1)
            }
        }
        .saturation(isLaunch ? 0 : 1)
        .accessibilityHidden(true)
    }

    private var accessibilityText: String {
        var parts = [item.title]
        if isLaunch {
            parts.append(String(localized: "Opens on a computer"))
        } else if !item.description.isEmpty {
            parts.append(item.description)
        }
        if item.needsVPN && !isLaunch {
            parts.append(String(localized: "Needs a VPN connection"))
        }
        return parts.joined(separator: ", ")
    }
}

// MARK: - Note

private struct DashboardNote: View {
    let item: DashboardItem

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if !item.title.isEmpty {
                Text(item.title).font(.subheadline.weight(.semibold))
            }
            if !item.description.isEmpty {
                Text(item.description)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .card(radius: 14)
        .accessibilityElement(children: .combine)
    }
}
